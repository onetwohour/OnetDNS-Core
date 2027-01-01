use super::{sync_folders, Staged};
use crate::ChangeError;

pub fn change_together<C, T>(
    changes: &[C],
    mut stage: impl FnMut(&C) -> Result<(Staged, T), ChangeError>,
    may_replace: impl Fn(&C) -> Result<(), ChangeError>,
    kept: impl Fn(&std::path::Path, &T) -> bool,
) -> Result<Vec<T>, ChangeError> {
    let staged: Vec<(Staged, T)> = changes.iter().map(&mut stage).collect::<Result<_, _>>()?;
    for (file, _) in &staged {
        file.flush().map_err(|e| failed_at(file.path(), &e))?;
    }
    let mut replaced = Vec::with_capacity(changes.len());
    let mut values = Vec::with_capacity(changes.len());
    for (change, (file, value)) in changes.iter().zip(staged) {
        let path = file.path().to_owned();
        let held = may_replace(change).and_then(|()| file.swap().map_err(|e| failed_at(&path, &e)));
        match held {
            Ok(held) => {
                replaced.push(held);
                values.push(value);
            }
            Err(error) => return Err(put_all_back(error, replaced, &values, kept)),
        }
    }
    match sync_folders(replaced.iter().map(Staged::path)) {
        Ok(()) => Ok(values),
        Err(error) => {
            let error = ChangeError::Failed(error.to_string());
            Err(put_all_back(error, replaced, &values, kept))
        }
    }
}

pub fn failed_at(path: &std::path::Path, error: &std::io::Error) -> ChangeError {
    ChangeError::Failed(format!("{}: {error}", path.display()))
}

fn put_all_back<T>(
    error: ChangeError,
    replaced: Vec<Staged>,
    values: &[T],
    kept: impl Fn(&std::path::Path, &T) -> bool,
) -> ChangeError {
    if replaced.is_empty() {
        return error;
    }
    let (mut failed, mut edited, mut restored) = (Vec::new(), Vec::new(), Vec::new());
    for (held, value) in replaced.into_iter().zip(values).rev() {
        let path = held.path().to_owned();
        if !kept(&path, value) {
            edited.push(path.display().to_string());
        } else if let Err(error) = held.put() {
            failed.push(format!("{}: {error}", path.display()));
        } else {
            restored.push(path);
        }
    }
    if let Err(error) = sync_folders(restored.iter().map(|path| path.as_path())) {
        failed.push(error.to_string());
    }
    let mut message = error.to_string();
    if failed.is_empty() && edited.is_empty() {
        message.push_str("; what was there before was put back");
    }
    for (what, files) in [
        ("putting back what was there before also failed", failed),
        ("files edited since this save were left as they are", edited),
    ] {
        if !files.is_empty() {
            message = format!("{message}; {what}: {}", files.join("; "));
        }
    }
    ChangeError::Failed(message)
}

#[cfg(test)]
#[path = "../../tests/unit/fs/together.rs"]
mod tests;
