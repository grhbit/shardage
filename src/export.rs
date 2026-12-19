use super::{File, Path, Result, Write, io};

pub(super) struct Destination {
    pub(super) path: std::path::PathBuf,
    directory: File,
}

pub(super) fn sheet_destination(path: &Path, reserved: Option<&Path>) -> Result<Destination> {
    let name = path.file_name().ok_or("expected a filename")?;
    if !path
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(name.as_encoded_bytes())
    {
        return Err("expected a filename, not a directory".into());
    }
    let parent = |p: &Path| {
        p.parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
            .canonicalize()
    };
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

pub(super) fn save_sheet(dest: &Destination, words: &str) -> Result<()> {
    let mut file = create(dest)?;
    // Write directly to the selected medium. Never stage plaintext elsewhere.
    file.write_all(words.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|_| "write failed; check for a partial file")?;
    Ok(())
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
    fn export_uses_reviewed_directory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("sheet 1.txt");
        let dest = sheet_destination(&path, None)?;
        save_sheet(&dest, "example")?;
        assert_eq!(std::fs::read(&path)?, b"example\n");
        Ok(())
    }
}
