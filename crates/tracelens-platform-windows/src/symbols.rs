//! Serialized local PE/PDB symbol lookup through DbgHelp.
//!
//! One resolver owns one DbgHelp session. DbgHelp is not thread-safe, so callers
//! must keep this value on a single worker thread. The search path is explicit
//! and local to loaded image directories. This module never enables a symbol
//! server or performs a network request.

use std::collections::BTreeMap;
use std::io;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Diagnostics::Debug::{
    IMAGEHLP_LINEW64, SYMBOL_INFOW, SYMOPT_DEFERRED_LOADS, SYMOPT_FAIL_CRITICAL_ERRORS,
    SYMOPT_LOAD_LINES, SYMOPT_NO_IMAGE_SEARCH, SYMOPT_NO_PROMPTS, SYMOPT_UNDNAME, SymCleanup,
    SymFromAddrW, SymGetLineFromAddrW64, SymInitializeW, SymLoadModuleExW, SymSetOptions,
    SymSetSearchPathW, SymUnloadModule64,
};
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::core::PCWSTR;

const MAX_SYMBOL_NAME_UNITS: usize = 4096;
static DBGHELP_SESSION_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolModule {
    pub image_path: PathBuf,
    pub base_address: u64,
    pub image_size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolResolutionStatus {
    Resolved,
    SymbolsMissing,
    ModuleUnmapped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAddress {
    pub address: u64,
    pub module_path: Option<PathBuf>,
    pub module_base: Option<u64>,
    pub rva: Option<u64>,
    pub function_name: Option<String>,
    pub source_file: Option<PathBuf>,
    pub source_line: Option<u32>,
    pub status: SymbolResolutionStatus,
}

/// DbgHelp session for local module symbols. Keep and use this object from one
/// dedicated worker thread because the native API has process-global state.
pub struct SymbolResolver {
    process: HANDLE,
    modules: BTreeMap<u64, SymbolModule>,
    initialized: bool,
    _session_lock: MutexGuard<'static, ()>,
}

impl std::fmt::Debug for SymbolResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SymbolResolver")
            .field("module_count", &self.modules.len())
            .field("initialized", &self.initialized)
            .finish()
    }
}

impl SymbolResolver {
    pub fn new() -> io::Result<Self> {
        let session_lock = DBGHELP_SESSION_LOCK
            .lock()
            .map_err(|_| io::Error::other("DbgHelp serialization lock was poisoned"))?;
        let process = unsafe { GetCurrentProcess() };
        let empty_path = [0_u16];
        // SAFETY: process is the current-process pseudo handle. The empty,
        // NUL-terminated path disables environment-derived symbol server paths.
        unsafe {
            SymSetOptions(
                SYMOPT_DEFERRED_LOADS
                    | SYMOPT_LOAD_LINES
                    | SYMOPT_NO_IMAGE_SEARCH
                    | SYMOPT_NO_PROMPTS
                    | SYMOPT_FAIL_CRITICAL_ERRORS
                    | SYMOPT_UNDNAME,
            );
            SymInitializeW(process, PCWSTR(empty_path.as_ptr()), false)
        }
        .map_err(win_error)?;
        Ok(Self {
            process,
            modules: BTreeMap::new(),
            initialized: true,
            _session_lock: session_lock,
        })
    }

    /// Load a specific PE image using its observed runtime base and image size.
    /// The image directory becomes the symbol search path. DbgHelp can resolve
    /// an adjacent local PDB or symbols embedded in the image.
    pub fn load_module(&mut self, module: SymbolModule) -> io::Result<()> {
        validate_module_range(module.base_address, module.image_size)?;
        if !module.image_path.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("PE image does not exist: {}", module.image_path.display()),
            ));
        }
        if self.modules.contains_key(&module.base_address) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("module base 0x{:X} is already loaded", module.base_address),
            ));
        }

        let directory = module.image_path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "PE image has no parent directory",
            )
        })?;
        let search_path = wide_path(directory)?;
        // SAFETY: process is an initialized DbgHelp session and search_path is
        // valid NUL-terminated UTF-16 for the duration of the call.
        unsafe { SymSetSearchPathW(self.process, PCWSTR(search_path.as_ptr())) }
            .map_err(win_error)?;

        let image_path = wide_path(&module.image_path)?;
        // SAFETY: paths are valid NUL-terminated UTF-16. No file handle is
        // transferred. Runtime base and image size were checked above.
        let loaded_base = unsafe {
            SymLoadModuleExW(
                self.process,
                None,
                PCWSTR(image_path.as_ptr()),
                PCWSTR::null(),
                module.base_address,
                module.image_size,
                None,
                None,
            )
        };
        if loaded_base == 0 {
            return Err(last_error("load PE module into DbgHelp"));
        }
        if loaded_base != module.base_address {
            // SAFETY: this module was just loaded by this resolver.
            let _ = unsafe { SymUnloadModule64(self.process, loaded_base) };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "DbgHelp loaded module at 0x{loaded_base:X}, expected 0x{:X}",
                    module.base_address
                ),
            ));
        }
        self.modules.insert(module.base_address, module);
        Ok(())
    }

    pub fn unload_module(&mut self, base_address: u64) -> io::Result<()> {
        let Some(module) = self.modules.get(&base_address) else {
            return Ok(());
        };
        // SAFETY: base_address belongs to a module loaded by this DbgHelp session.
        unsafe { SymUnloadModule64(self.process, base_address) }.map_err(win_error)?;
        let _ = module;
        self.modules.remove(&base_address);
        Ok(())
    }

    /// Resolve a sampled instruction address against loaded module mappings.
    /// Missing symbols remain explicit and never receive a synthesized name.
    pub fn resolve_address(&mut self, address: u64) -> io::Result<ResolvedAddress> {
        let module = self
            .modules
            .range(..=address)
            .next_back()
            .map(|(_, module)| module)
            .filter(|module| {
                relative_virtual_address(module.base_address, module.image_size, address).is_some()
            });
        let Some(module) = module else {
            return Ok(ResolvedAddress {
                address,
                module_path: None,
                module_base: None,
                rva: None,
                function_name: None,
                source_file: None,
                source_line: None,
                status: SymbolResolutionStatus::ModuleUnmapped,
            });
        };
        let rva = relative_virtual_address(module.base_address, module.image_size, address)
            .expect("module range was checked above");

        let name_capacity = size_of::<SYMBOL_INFOW>() + MAX_SYMBOL_NAME_UNITS * size_of::<u16>();
        let mut buffer = vec![0_u64; name_capacity.div_ceil(size_of::<u64>())];
        let symbol = buffer.as_mut_ptr().cast::<SYMBOL_INFOW>();
        // SAFETY: buffer is u64-aligned and large enough for SYMBOL_INFOW plus
        // MAX_SYMBOL_NAME_UNITS UTF-16 code units. DbgHelp initializes the struct.
        unsafe {
            (*symbol).SizeOfStruct = size_of::<SYMBOL_INFOW>() as u32;
            (*symbol).MaxNameLen = MAX_SYMBOL_NAME_UNITS as u32;
        }
        let mut displacement = 0_u64;
        // SAFETY: symbol points to the correctly sized output buffer above.
        let has_symbol =
            unsafe { SymFromAddrW(self.process, address, Some(&mut displacement), symbol).is_ok() };
        if !has_symbol {
            return Ok(ResolvedAddress {
                address,
                module_path: Some(module.image_path.clone()),
                module_base: Some(module.base_address),
                rva: Some(rva),
                function_name: None,
                source_file: None,
                source_line: None,
                status: SymbolResolutionStatus::SymbolsMissing,
            });
        }

        // SAFETY: DbgHelp wrote NameLen code units within the sized buffer and
        // the API contract includes no NUL requirement for the length-delimited name.
        let function_name = unsafe {
            let name_length = (*symbol).NameLen as usize;
            if name_length > MAX_SYMBOL_NAME_UNITS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DbgHelp returned a symbol name longer than its output buffer",
                ));
            }
            let name = std::slice::from_raw_parts((*symbol).Name.as_ptr(), name_length);
            String::from_utf16_lossy(name)
        };

        // SAFETY: SizeOfStruct matches the initialized output struct. DbgHelp
        // may return an error when line information is absent, which is optional.
        let (source_file, source_line) = unsafe {
            let mut line: IMAGEHLP_LINEW64 = zeroed();
            line.SizeOfStruct = size_of::<IMAGEHLP_LINEW64>() as u32;
            let mut line_displacement = 0_u32;
            if SymGetLineFromAddrW64(self.process, address, &mut line_displacement, &mut line)
                .is_ok()
                && !line.FileName.0.is_null()
            {
                let file = PCWSTR(line.FileName.0).to_string().ok().map(PathBuf::from);
                (file, Some(line.LineNumber))
            } else {
                (None, None)
            }
        };

        Ok(ResolvedAddress {
            address,
            module_path: Some(module.image_path.clone()),
            module_base: Some(module.base_address),
            rva: Some(rva),
            function_name: Some(function_name),
            source_file,
            source_line,
            status: SymbolResolutionStatus::Resolved,
        })
    }
}

impl Drop for SymbolResolver {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: this resolver owns the initialized DbgHelp session and is
            // dropped only after its synchronous calls have finished.
            let _ = unsafe { SymCleanup(self.process) };
            self.initialized = false;
        }
    }
}

pub fn relative_virtual_address(base: u64, size: u32, address: u64) -> Option<u64> {
    let end = base.checked_add(u64::from(size))?;
    if size > 0 && address >= base && address < end {
        Some(address - base)
    } else {
        None
    }
}

fn validate_module_range(base: u64, size: u32) -> io::Result<()> {
    if size == 0 || base.checked_add(u64::from(size)).is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "module base and image size do not form a valid address range",
        ));
    }
    Ok(())
}

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let text = path.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "symbol path is not valid Unicode",
        )
    })?;
    if text.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "symbol path contains a NUL character",
        ));
    }
    Ok(text.encode_utf16().chain(Some(0)).collect())
}

fn win_error(error: windows::core::Error) -> io::Error {
    io::Error::from_raw_os_error(crate::win32_error_code(&error))
}

fn last_error(context: &'static str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::new(error.kind(), format!("{context}: {error}"))
}

#[cfg(test)]
mod tests {
    use super::{SymbolModule, SymbolResolutionStatus, SymbolResolver, relative_virtual_address};
    use std::path::PathBuf;

    #[test]
    fn address_mapping_uses_half_open_module_range() {
        assert_eq!(relative_virtual_address(0x1000, 0x100, 0x1000), Some(0));
        assert_eq!(relative_virtual_address(0x1000, 0x100, 0x10ff), Some(0xff));
        assert_eq!(relative_virtual_address(0x1000, 0x100, 0x1100), None);
        assert_eq!(relative_virtual_address(0x1000, 0x100, 0x0fff), None);
    }

    #[test]
    fn address_mapping_rejects_overflow_and_zero_size() {
        assert_eq!(
            relative_virtual_address(u64::MAX - 2, 8, u64::MAX - 1),
            None
        );
        assert_eq!(relative_virtual_address(0x1000, 0, 0x1000), None);
    }

    #[test]
    fn resolver_keeps_unmapped_and_missing_image_states_explicit() {
        let mut resolver = SymbolResolver::new().expect("initialize local DbgHelp session");
        let unresolved = resolver
            .resolve_address(0x1234)
            .expect("unmapped address should be a result, not an error");
        assert_eq!(unresolved.status, SymbolResolutionStatus::ModuleUnmapped);
        assert_eq!(unresolved.function_name, None);

        let error = resolver
            .load_module(SymbolModule {
                image_path: PathBuf::from("Z:\\TraceLens-test-missing-image.exe"),
                base_address: 0x1400_0000,
                image_size: 0x1000,
            })
            .expect_err("missing image must fail rather than create a symbol mapping");
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }
}
