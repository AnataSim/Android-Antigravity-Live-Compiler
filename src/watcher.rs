use crate::compiler::run_build;
use crate::state::SharedState;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Spawns a lightweight background file watcher that triggers recompilation on file saves.
pub fn spawn_watcher(state: SharedState, custom_cmd: Option<String>) {
    std::thread::spawn(move || {
        let root = {
            let st = state.lock().unwrap();
            st.project_dir.clone()
        };
        let mut snapshot = snapshot_mtimes(&root);

        loop {
            std::thread::sleep(Duration::from_millis(800));
            let watch_enabled = {
                let st = state.lock().unwrap();
                st.watch_enabled
            };
            if !watch_enabled {
                continue;
            }

            let current = snapshot_mtimes(&root);
            if current != snapshot {
                snapshot = current;
                run_build(&state, custom_cmd.as_deref());
            }
        }
    });
}

fn snapshot_mtimes(root: &Path) -> HashMap<PathBuf, SystemTime> {
    let mut map = HashMap::new();
    collect_mtimes(root, 0, &mut map);
    map
}

fn collect_mtimes(dir: &Path, depth: usize, out: &mut HashMap<PathBuf, SystemTime>) {
    if depth > 5 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | "target" | "node_modules" | "dist" | ".next" | ".cache"
        ) {
            continue;
        }
        let path = entry.path();
        if crate::security::is_sensitive_path(&path) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_mtimes(&path, depth + 1, out);
        } else if let Ok(mtime) = meta.modified() {
            out.insert(path, mtime);
        }
    }
}
