# TraceLens UI Design System

## Principles

TraceLens uses a restrained desktop-tool visual language. Information density is
balanced with clear state, predictable navigation, and bounded data views. UI
code presents collected data and never creates substitute trace records.

## Visual tokens

- **Themes**: Dark and Light are first-class modes and are persisted through
  eframe storage.
- **Accent**: Blue (`#52A4FF`) is the default. Teal, amber, and violet presets
  are available in Settings. The accent is used for selection, links, and active
  controls.
- **Status colors**: green means active or healthy, amber means degraded or
  pending, and red means an error. Permission denial is shown as its own state.
- **Spacing**: use 8 px as the base unit. Page sections use 8–16 px gaps and
  cards use consistent internal padding.
- **Typography**: headings identify the current task, small uppercase labels
  identify metadata groups, and body text carries evidence or state details.
- **Cards and groups**: `ui.group` is used for bounded sections. Avoid decorative
  panels that do not carry user-relevant information.
- **Tables and charts**: large result sets use virtualized rows or bounded pages.
  Charts use explicit time windows and display source or availability status.

## Interaction states

Every data page should expose loading, empty, unavailable, error, and ready
states. Error messages use the shared message row and include the failing
operation. Empty states explain whether no data was collected or a filter has
excluded all results.

## Global interaction

- `Ctrl+K` opens the page command palette.
- The Recent row provides fast access to the last five pages.
- Navigation is grouped into Overview, Explore, Diagnostics, Automation,
  Intelligence, and System.
- Page changes use one navigation path so page-specific background queries are
  not recreated by rendering.

## Accessibility and performance

Controls have text labels in addition to icons. The minimum window size keeps
the main navigation and content usable on compact displays. Long text wraps in
bounded regions. Historical event and session lists remain keyset-paged and
virtualized, and SQLite or ETW operations stay off the UI thread.
