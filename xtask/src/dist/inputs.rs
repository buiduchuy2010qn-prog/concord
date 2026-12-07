//! What a host watches to know when to run `dist` again. A directory in the list stands for its
//! child names alone, which is how Flutter's hook runner compares one, so every directory a
//! source could appear in is listed beside the files.

use std::collections::BTreeSet;
use std::io;
use std::path::{Component, Path, PathBuf};

const ALWAYS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    "cmake",
];

#[derive(Debug, Default)]
pub struct Inputs {
    pub files: BTreeSet<PathBuf>,
    pub directories: BTreeSet<PathBuf>,
}

/// The paths a cargo dep-info file lists: `output: input input`, a space in a path escaped.
/// Cargo writes them relative only under `build.dep-info-basedir`, and then from a base the file
/// does not name.
pub fn dep_info(text: &str) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for (output, inputs) in text.lines().filter_map(|line| line.split_once(": ")) {
        refuse_relative(Path::new(output))?;
        let mut path = String::new();
        let mut chars = inputs.chars().peekable();
        while let Some(next) = chars.next() {
            match next {
                '\\' if chars.peek() == Some(&' ') => path.extend(chars.next()),
                ' ' => out.push(std::mem::take(&mut path)),
                other => path.push(other),
            }
        }
        out.push(path);
    }
    let paths: Vec<PathBuf> = out
        .into_iter()
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .collect();
    for path in &paths {
        refuse_relative(path)?;
    }
    Ok(paths)
}

fn refuse_relative(path: &Path) -> Result<(), String> {
    if path.is_absolute() {
        return Ok(());
    }
    Err(format!(
        "dep-info lists the relative path {}: dist does not support `build.dep-info-basedir`; \
         remove that setting",
        path.display()
    ))
}

/// Keeps what is inside `workspace` and outside the build directories. Symbolic links are
/// resolved to decide that, but a path is listed by the name the build reached it through,
/// spelled from `workspace` as given: a link pointed elsewhere later is still the same name.
pub fn collect(workspace: &Path, built: &[PathBuf], listed: &[PathBuf]) -> io::Result<Inputs> {
    let mut walk = Walk {
        workspace,
        root: std::fs::canonicalize(workspace)?,
        built: built
            .iter()
            .filter_map(|dir| std::fs::canonicalize(dir).ok())
            .collect(),
        walked: BTreeSet::new(),
        descending: Vec::new(),
        inputs: Inputs::default(),
    };
    let always = ALWAYS.iter().map(|path| workspace.join(path));
    for path in listed.iter().cloned().chain(always) {
        if let Some(relative) = walk.relative(&path)? {
            walk.add(&relative)?;
            walk.parents(&relative);
        }
    }
    Ok(walk.inputs)
}

struct Walk<'a> {
    workspace: &'a Path,
    root: PathBuf,
    built: Vec<PathBuf>,
    walked: BTreeSet<PathBuf>,
    /// The resolved directories being read, so a link back up stops instead of looping.
    descending: Vec<PathBuf>,
    inputs: Inputs,
}

impl Walk<'_> {
    fn relative(&self, path: &Path) -> io::Result<Option<PathBuf>> {
        let Ok(real) = std::fs::canonicalize(path) else {
            return Ok(None);
        };
        if self.built.iter().any(|dir| real.starts_with(dir)) {
            return Ok(None);
        }
        let Ok(inside) = real.strip_prefix(&self.root) else {
            return Ok(None);
        };
        if inside.components().any(|part| part.as_os_str() == ".git") {
            return Ok(None);
        }
        let named = accessed(path)?;
        let name = named
            .strip_prefix(self.workspace)
            .or_else(|_| named.strip_prefix(&self.root))
            .map_err(|_| {
                io::Error::other(format!(
                    "{} reaches the workspace through a name outside it",
                    path.display()
                ))
            })?;
        Ok(Some(name.to_path_buf()))
    }

    fn add(&mut self, relative: &Path) -> io::Result<()> {
        let spelled = self.workspace.join(relative);
        if !spelled.is_dir() {
            self.inputs.files.insert(spelled);
            return Ok(());
        }
        if !self.walked.insert(relative.to_path_buf()) {
            return Ok(());
        }
        if !relative.as_os_str().is_empty() {
            self.inputs.directories.insert(spelled.clone());
        }
        let real = std::fs::canonicalize(&spelled)?;
        if self.descending.contains(&real) {
            return Ok(());
        }
        self.descending.push(real);
        for entry in std::fs::read_dir(&spelled)? {
            if let Some(child) = self.relative(&entry?.path())? {
                self.add(&child)?;
            }
        }
        self.descending.pop();
        Ok(())
    }

    /// Up to the workspace, itself left out, with the manifest each level may hold.
    fn parents(&mut self, relative: &Path) {
        let above = relative
            .ancestors()
            .skip(1)
            .filter(|dir| !dir.as_os_str().is_empty());
        for directory in above {
            let directory = self.workspace.join(directory);
            let manifest = directory.join("Cargo.toml");
            if manifest.is_file() {
                self.inputs.files.insert(manifest);
            }
            self.inputs.directories.insert(directory);
        }
    }
}

/// The name the build used: `.` dropped and `..` taking back the component before it, which
/// holds only when that component is not a symbolic link.
fn accessed(path: &Path) -> io::Result<PathBuf> {
    let mut named = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                let link = std::fs::symlink_metadata(&named)
                    .is_ok_and(|found| found.file_type().is_symlink());
                if link || !named.pop() {
                    return Err(io::Error::other(format!(
                        "{}: its `..` follows a symbolic link or leaves the root, so the name \
                         the build used cannot be listed",
                        path.display()
                    )));
                }
            }
            other => named.push(other),
        }
    }
    Ok(named)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = if cfg!(windows) { "C:\\w\\" } else { "/w/" };

    #[test]
    fn dep_info_keeps_escaped_spaces_and_drive_letters() {
        let found = dep_info(&format!(
            "{ROOT}concord: {ROOT}a.rs {ROOT}with\\ space/b.rs\n\n"
        ))
        .unwrap();
        let expected = [format!("{ROOT}a.rs"), format!("{ROOT}with space/b.rs")];
        assert_eq!(found, expected.map(PathBuf::from));
    }

    #[test]
    fn a_relative_dep_info_path_is_refused() {
        for text in [
            format!("{ROOT}concord: {ROOT}a.rs crates/b.rs\n"),
            format!("concord: {ROOT}a.rs\n"),
        ] {
            let refused = dep_info(&text).unwrap_err();
            assert!(refused.contains("build.dep-info-basedir"), "{refused}");
        }
    }

    #[test]
    fn directories_expand_and_parents_are_listed() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("w");
        for file in [
            "Cargo.toml",
            "Cargo.lock",
            "vendor/ts/Cargo.toml",
            "vendor/ts/tsnet/tsnet.go",
            "vendor/ts/tsnet/sub/deep.go",
            "xtask/src/main.rs",
            "xtask/Cargo.toml",
            "cmake/a.cmake",
            "target/release/build/out/gen.rs",
            "unused/other.rs",
        ] {
            let file = root.join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "x").unwrap();
        }
        let outside = temp.path().join("registry.rs");
        std::fs::write(&outside, "x").unwrap();
        let listed = [
            root.join("vendor/ts/tsnet"),
            root.join("xtask/src/main.rs"),
            root.join("target/release/build/out/gen.rs"),
            root.join("missing.rs"),
            outside,
        ];
        let inputs = collect(&root, &[root.join("target")], &listed).unwrap();
        let files = [
            "Cargo.lock",
            "Cargo.toml",
            "cmake/a.cmake",
            "vendor/ts/Cargo.toml",
            "vendor/ts/tsnet/sub/deep.go",
            "vendor/ts/tsnet/tsnet.go",
            "xtask/Cargo.toml",
            "xtask/src/main.rs",
        ];
        assert_eq!(inputs.files, files.map(|file| root.join(file)).into());
        let directories = [
            "cmake",
            "vendor",
            "vendor/ts",
            "vendor/ts/tsnet",
            "vendor/ts/tsnet/sub",
            "xtask",
            "xtask/src",
        ];
        assert_eq!(
            inputs.directories,
            directories.map(|dir| root.join(dir)).into()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            for dir in ["cores", "assets", "crates/engine/src"] {
                std::fs::create_dir_all(root.join(dir)).unwrap();
            }
            for (name, text) in [("cores/a", "A"), ("cores/b", "B")] {
                std::fs::write(root.join(name), text).unwrap();
            }
            let core = root.join("core");
            let ca = root.join("assets/ca.crt");
            symlink(root.join("cores/a"), &core).unwrap();
            symlink(root.join("cores/a"), &ca).unwrap();
            symlink(root.join("vendor/ts"), root.join("linked")).unwrap();
            symlink(root.join("vendor/ts"), root.join("vendor/ts/tsnet/sub/up")).unwrap();
            symlink(temp.path().join("registry.rs"), root.join("away.rs")).unwrap();
            symlink(root.join("target/release"), root.join("built")).unwrap();
            let listed = [
                core.clone(),
                root.join("crates/engine/src/../../../assets/ca.crt"),
                root.join("linked/tsnet/tsnet.go"),
                root.join("vendor/ts/tsnet"),
                root.join("away.rs"),
                root.join("built/build/out/gen.rs"),
            ];
            let inputs = collect(&root, &[root.join("target")], &listed).unwrap();
            let reads =
                |file: &&PathBuf, text: &str| std::fs::read_to_string(file).unwrap() == text;
            let named: Vec<&PathBuf> = inputs
                .files
                .iter()
                .filter(|file| reads(file, "A"))
                .collect();
            assert_eq!(named, [&ca, &core]);
            for link in [&ca, &core] {
                std::fs::remove_file(link).unwrap();
                symlink(root.join("cores/b"), link).unwrap();
            }
            assert!(named.iter().all(|file| reads(file, "B")));

            assert!(inputs.files.contains(&root.join("linked/tsnet/tsnet.go")));
            assert!(inputs.directories.contains(&root.join("linked/tsnet")));
            assert!(
                inputs
                    .directories
                    .contains(&root.join("vendor/ts/tsnet/sub/up"))
            );
            assert!(
                inputs
                    .files
                    .contains(&root.join("vendor/ts/tsnet/sub/up/Cargo.toml"))
            );
            for gone in ["away.rs", "built", "built/build/out/gen.rs"] {
                let gone = root.join(gone);
                assert!(!inputs.files.contains(&gone) && !inputs.directories.contains(&gone));
            }

            let through_a_link = [root.join("linked/../ts/tsnet/tsnet.go")];
            let refused = collect(&root, &[], &through_a_link).unwrap_err();
            assert!(refused.to_string().contains("symbolic link"), "{refused}");
        }
    }
}
