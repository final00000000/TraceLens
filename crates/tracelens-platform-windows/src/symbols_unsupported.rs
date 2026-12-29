use std::io;
use std::path::PathBuf;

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

#[derive(Debug, Default)]
pub struct SymbolResolver;

impl SymbolResolver {
    pub fn new() -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "PDB symbol resolution is available only on Windows",
        ))
    }

    pub fn load_module(&mut self, _module: SymbolModule) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "PDB symbol resolution is available only on Windows",
        ))
    }

    pub fn unload_module(&mut self, _base_address: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "PDB symbol resolution is available only on Windows",
        ))
    }

    pub fn resolve_address(&mut self, address: u64) -> io::Result<ResolvedAddress> {
        Ok(ResolvedAddress {
            address,
            module_path: None,
            module_base: None,
            rva: None,
            function_name: None,
            source_file: None,
            source_line: None,
            status: SymbolResolutionStatus::ModuleUnmapped,
        })
    }
}
