use super::{File, Path, Result, Write, io};

pub(super) struct Destination {
    pub(super) path: std::path::PathBuf,
    directory: File,
}

pub(super) fn sheet_destination(path: &Path, reserved: Option<&Path>) -> Result<Destination> {
    let name = super::filename(path)?;
    let parent = |p: &Path| super::parent_dir(p).canonicalize();
    let directory = parent(path)?;
    if let Some(target) = reserved
        && target
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case(name))
        && parent(target)? == directory
    {
        return Err("reserved backup destination".into());
    }
    let dest = directory.join(name);
    match dest.symlink_metadata() {
        Ok(_) => return Err("destination already exists".into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(Destination {
        path: dest,
        directory: pin(&directory)?,
    })
}

// Once the file itself is synced, directory sync errors are durability warnings.
pub(super) fn save_sheet(dest: &Destination, words: &str) -> Result<Option<io::Error>> {
    save_with_sync(dest, words, super::sync_directory)
}

fn save_with_sync(
    dest: &Destination,
    words: &str,
    sync: impl FnOnce(&File) -> io::Result<()>,
) -> Result<Option<io::Error>> {
    let mut file = create(dest)?;
    // Write directly to the selected medium. Never stage plaintext elsewhere.
    file.write_all(words.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("write failed; check for a partial file: {e}"))?;
    Ok(sync(&dest.directory).err())
}

fn pin(directory: &Path) -> Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    Ok(File::from(open(
        directory,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?))
}

fn create(dest: &Destination) -> Result<File> {
    use rustix::fs::{Mode, OFlags, openat};
    use std::os::unix::fs::MetadataExt;
    let pinned = dest.directory.metadata()?;
    let current = dest
        .path
        .parent()
        .ok_or("missing parent")?
        .symlink_metadata()?;
    if (current.dev(), current.ino()) != (pinned.dev(), pinned.ino()) {
        return Err("destination changed, review again".into());
    }
    // Resolve only the final component relative to the reviewed directory.
    let name = dest.path.file_name().ok_or("missing filename")?;
    Ok(File::from(openat(
        &dest.directory,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_never_overwrites_a_late_arrival() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("복구.txt");
        let dest = sheet_destination(&path, None)?;
        std::fs::write(&path, "existing")?;
        assert!(save_sheet(&dest, "example").is_err());
        assert_eq!(std::fs::read_to_string(&path)?, "existing");
        Ok(())
    }

    #[test]
    fn directory_sync_failure_preserves_completed_export() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sheet.txt");
        let dest = sheet_destination(&path, None)?;
        let warning = save_with_sync(&dest, "example", |_| Err(io::Error::other("sync fault")))?;
        assert_eq!(warning.unwrap().to_string(), "sync fault");
        assert_eq!(std::fs::read(&path)?, b"example\n");
        Ok(())
    }

    #[test]
    fn export_uses_reviewed_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sheet 1.txt");
        let dest = sheet_destination(&path, None)?;
        assert!(save_sheet(&dest, "example")?.is_none());
        assert_eq!(std::fs::read(&path)?, b"example\n");
        Ok(())
    }
}
