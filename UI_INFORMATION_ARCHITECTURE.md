# TraceLens UI Information Architecture

## Navigation map

### Overview

- Dashboard
- System Monitor

### Explore

- Timeline
- Event Explorer
- Process Explorer
- File System
- Network Lab
- Sessions

### Diagnostics

- Diagnostics
- Performance Lab
- Advanced Profiler
- Advanced Analysis

### Automation

- Plugin Manager

### Intelligence

- AI Assistant
- Knowledge Base

### System

- Data Sources
- Settings

## Workspace behavior

The left navigation is grouped but preserves all existing pages. The header keeps
live capture status and the main content area shows a bounded Recent row. Recent
pages are de-duplicated and limited to five entries. `Ctrl+K` opens a searchable
command palette for direct page navigation.

Theme mode, accent color, current page, and recent page order are stored in the
eframe application storage. Collection data, event history, and credentials are
not stored by this preference layer.

## Data boundaries

Page transitions may schedule existing asynchronous queries for the destination
page. They do not synchronously query SQLite or start a second collector. Event,
session, file, network, metric, and profiler views retain their existing bounded
pages and time-window filters. The global navigation controls do not claim to be
filters over every data source unless the destination page implements that
filter.

## Future extension point

The workspace model can later host saved query tabs or side-by-side sessions.
P19 keeps a reliable single-workspace and recent-page model because the current
egui shell does not need a complex native multi-window abstraction.
