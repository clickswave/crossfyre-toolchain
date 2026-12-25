// Directories a command works in and removes when it is done: what an install downloads and
// unpacks, a capture session's keys and browser profile.

/// A directory of one command's own, with a random name, removed with everything in it when
/// this is dropped. What is written there is opened again by path, by this process and by
/// the programs it is handed to, so nobody else may be able to change it meanwhile.
pub(crate) struct ScratchDir {
    path: std::path::PathBuf,
}

impl ScratchDir {
    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A new [`ScratchDir`] in the temp dir, its name starting with `prefix`, mode 700 on Unix.
/// Elevated on Windows it is in the system's temp dir instead and open to administrators
/// only, since the operator's %TEMP% is theirs to change; see
/// [`super::win::admin_temp_dir`].
pub(crate) fn scratch_dir(prefix: &str) -> std::io::Result<ScratchDir> {
    #[cfg(windows)]
    if super::sudo_user::root_guards() {
        let path = super::win::admin_temp_dir(prefix)?;
        return Ok(ScratchDir { path });
    }
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    Ok(ScratchDir {
        path: builder.tempdir()?.keep(),
    })
}

#[cfg(test)]
mod tests {
    /// An elevated install checks a download and then opens it again by path, to unpack it
    /// and to copy the binary out. In the operator's own %TEMP%, a program they run without
    /// elevation could swap the file in between.
    #[test]
    fn the_installers_download_only_into_a_scratch_dir() {
        for (name, source) in [
            ("install.rs", include_str!("install.rs")),
            ("components.rs", include_str!("components.rs")),
        ] {
            let code = source
                .split_once("\n#[cfg(test)]\nmod tests")
                .map_or(source, |(code, _)| code);
            for direct in ["tempdir()", "NamedTempFile::new()", "env::temp_dir()"] {
                assert!(!code.contains(direct), "{name} calls {direct}");
            }
            assert!(code.contains("scratch_dir("), "{name} makes no scratch dir");
        }
    }

    /// The tar an elevated install runs is named from the system's own directory. An
    /// elevated prompt takes its environment from the operator, `SystemRoot` with it.
    #[test]
    fn the_tar_that_unpacks_a_release_is_not_named_by_the_environment() {
        for (name, source) in [
            ("install.rs", include_str!("install.rs")),
            ("doctor.rs", include_str!("doctor.rs")),
        ] {
            assert!(!source.contains("SystemRoot"), "{name} reads SystemRoot");
        }
    }

    /// Elevated on Windows, the operator's %TEMP% is theirs to change, and a junction
    /// they put in place of the directory would send what is written there anywhere on
    /// the machine.
    #[cfg(windows)]
    #[test]
    fn an_elevated_scratch_dir_is_admin_only_and_outside_the_operators_temp() {
        let _root = crate::toolchain::sudo_user::act_as_root();
        let dir = super::scratch_dir("cfx-test-").expect("scratch dir");
        assert!(
            !dir.path().starts_with(std::env::temp_dir()),
            "{} is in the operator's temp dir",
            dir.path().display()
        );
        let secured = crate::toolchain::win::security_of(dir.path()).expect("security");
        const ADMINS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];
        if ADMINS.contains(&secured.owner.as_str()) {
            let allows = secured.allows.expect("an access list");
            assert!(!allows.is_empty(), "nobody may open it");
            for (sid, _) in &allows {
                assert!(ADMINS.contains(&sid.as_str()), "{sid} may open the dir");
            }
        } else {
            // Wine, which these tests also run under, keeps no security a directory is
            // made with and reports one of its own.
            eprintln!("access list not checked: this system did not keep it");
        }
        std::fs::write(dir.path().join("download.zip"), "x").expect("write inside");
        let path = dir.path().to_path_buf();
        drop(dir);
        assert!(!path.exists(), "the directory outlived its command");
    }
}
