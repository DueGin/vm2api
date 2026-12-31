//! Native port of `docker/kin-os/build.mjs`.
//!
//! Prewarms or builds guest OS images from the shared `vm2_slot::naming` OS catalog without
//! invoking Node during container boot.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use vm2_slot::boot_audit::REGULAR_ETC_TARGETS_LABEL;
use vm2_slot::env::SlotEnv;
use vm2_slot::naming::{OS_ORDER, image_for_kernel, os_spec};

#[derive(Clone, Debug, PartialEq, Eq)]
struct LocalImage {
    id: String,
    regular_etc_targets: bool,
}

trait DockerCli {
    fn inspect_image(&self, tag: &str) -> Option<LocalImage>;
    fn pull(&self, image: &str) -> bool;
    fn tag(&self, source: &str, target: &str) -> bool;
    fn build(&self, image: &str, context_dir: &Path) -> i32;
}

struct SystemDocker;

impl DockerCli for SystemDocker {
    fn inspect_image(&self, tag: &str) -> Option<LocalImage> {
        let output = Command::new("docker")
            .args(["image", "inspect", tag])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        parse_inspect_json(&output.stdout)
    }

    fn pull(&self, image: &str) -> bool {
        Command::new("docker")
            .args(["pull", image])
            .status()
            .is_ok_and(|s| s.success())
    }

    fn tag(&self, source: &str, target: &str) -> bool {
        Command::new("docker")
            .args(["tag", source, target])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    fn build(&self, image: &str, context_dir: &Path) -> i32 {
        match Command::new("docker")
            .args(["build", "-t", image])
            .arg(context_dir)
            .status()
        {
            Ok(status) if status.success() => 0,
            Ok(status) => status.code().unwrap_or(1),
            Err(_) => 1,
        }
    }
}

pub fn run(args: &[String]) -> i32 {
    let env = SlotEnv::from_process();
    let kin_os_root = resolve_kin_os_root();
    run_with(args, &env, &kin_os_root, &SystemDocker)
}

fn run_with<D: DockerCli>(args: &[String], env: &SlotEnv, kin_os_root: &Path, docker: &D) -> i32 {
    let force = args.iter().any(|a| a == "--force");
    let pull_only = args.iter().any(|a| a == "--pull-only");
    let pull = pull_only || args.iter().any(|a| a == "--pull");
    let only: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with("--"))
        .collect();

    for kernel in OS_ORDER {
        let Some(meta) = os_spec(kernel) else {
            continue;
        };
        if !only.is_empty()
            && !only
                .iter()
                .any(|arg| kernel.contains(arg) || meta.dir.contains(arg) || meta.family == *arg)
        {
            continue;
        }
        let image = image_for_kernel(kernel, env);
        let before = docker.inspect_image(&image);
        // Tags are mutable: --pull refreshes an existing image so guest fixes reach cached hosts,
        // but must never silently downgrade a compatible local image to one lacking the regular
        // /etc target contract required at slot boot.
        if pull && docker.pull(&image) {
            let after = docker.inspect_image(&image);
            if after.as_ref().is_some_and(|img| img.regular_etc_targets) {
                continue;
            }
            if let Some(prev) = before.as_ref().filter(|img| img.regular_etc_targets) {
                let needs_restore = after.as_ref().map(|a| a.id.as_str()) != Some(prev.id.as_str());
                let restored = !needs_restore || docker.tag(&prev.id, &image);
                if restored {
                    eprintln!(
                        "vm2api: pulled {image} lacks {REGULAR_ETC_TARGETS_LABEL}=1; restored local compatible image {} (set KIN_OS_REGISTRY to a registry with updated guest images)",
                        prev.id
                    );
                    if pull_only || !force {
                        continue;
                    }
                } else {
                    eprintln!(
                        "vm2api: pulled {image} lacks {REGULAR_ETC_TARGETS_LABEL}=1 and restoring local image {} failed (set KIN_OS_REGISTRY or rebuild locally)",
                        prev.id
                    );
                    if pull_only {
                        continue;
                    }
                }
            } else {
                eprintln!(
                    "vm2api: pulled {image} lacks {REGULAR_ETC_TARGETS_LABEL}=1; slots will refuse to boot it until updated (set KIN_OS_REGISTRY or rebuild locally)"
                );
                if pull_only {
                    continue;
                }
            }
        } else if !force && before.as_ref().is_some_and(|img| img.regular_etc_targets) {
            println!("vm2api: keep existing {image}");
            continue;
        } else if pull_only {
            if before.is_some() {
                eprintln!(
                    "vm2api: existing {image} lacks {REGULAR_ETC_TARGETS_LABEL}=1; set KIN_OS_REGISTRY or rebuild locally"
                );
            } else {
                eprintln!("vm2api: {image} not pulled; will build on first slot start");
            }
            continue;
        }
        let context_dir = kin_os_root.join(meta.dir);
        let code = docker.build(&image, &context_dir);
        if code != 0 {
            return code;
        }
    }
    0
}

fn parse_inspect_json(stdout: &[u8]) -> Option<LocalImage> {
    let docs: serde_json::Value = serde_json::from_slice(stdout).ok()?;
    let doc = docs.as_array()?.first()?;
    let id = doc.get("Id")?.as_str()?.trim();
    if id.is_empty() {
        return None;
    }
    let regular_etc_targets = doc
        .pointer("/Config/Labels")
        .and_then(serde_json::Value::as_object)
        .and_then(|labels| labels.get(REGULAR_ETC_TARGETS_LABEL))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        == Some("1");
    Some(LocalImage {
        id: id.to_owned(),
        regular_etc_targets,
    })
}

fn resolve_kin_os_root() -> PathBuf {
    if let Ok(root) = std::env::var("KIN_PROJECT_ROOT") {
        let trimmed = root.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("docker/kin-os");
        }
    }
    let default_root = Path::new("/opt/vm2api/docker/kin-os");
    if default_root.is_dir() {
        return default_root.to_path_buf();
    }
    if let Ok(cwd) = std::env::current_dir() {
        let local = cwd.join("docker/kin-os");
        if local.is_dir() {
            return local;
        }
    }
    default_root.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    struct FakeDocker {
        tags: RefCell<HashMap<String, LocalImage>>,
        by_id: RefCell<HashMap<String, LocalImage>>,
        pull_results: HashMap<String, Result<LocalImage, ()>>,
        tag_fails: bool,
        calls: RefCell<Vec<String>>,
    }

    impl FakeDocker {
        fn new() -> Self {
            Self {
                tags: RefCell::new(HashMap::new()),
                by_id: RefCell::new(HashMap::new()),
                pull_results: HashMap::new(),
                tag_fails: false,
                calls: RefCell::new(Vec::new()),
            }
        }

        fn with_local(self, tag: &str, id: &str, regular_etc_targets: bool) -> Self {
            let img = LocalImage {
                id: id.to_owned(),
                regular_etc_targets,
            };
            self.tags.borrow_mut().insert(tag.to_owned(), img.clone());
            self.by_id.borrow_mut().insert(id.to_owned(), img);
            self
        }

        fn with_pull(mut self, tag: &str, id: &str, regular_etc_targets: bool) -> Self {
            let img = LocalImage {
                id: id.to_owned(),
                regular_etc_targets,
            };
            self.by_id.borrow_mut().insert(id.to_owned(), img.clone());
            self.pull_results.insert(tag.to_owned(), Ok(img));
            self
        }

        fn with_pull_failure(mut self, tag: &str) -> Self {
            self.pull_results.insert(tag.to_owned(), Err(()));
            self
        }

        fn with_tag_failure(mut self) -> Self {
            self.tag_fails = true;
            self
        }
    }

    impl DockerCli for FakeDocker {
        fn inspect_image(&self, tag: &str) -> Option<LocalImage> {
            self.tags.borrow().get(tag).cloned()
        }

        fn pull(&self, image: &str) -> bool {
            self.calls.borrow_mut().push(format!("pull:{image}"));
            match self.pull_results.get(image) {
                Some(Ok(img)) => {
                    self.tags.borrow_mut().insert(image.to_owned(), img.clone());
                    true
                }
                _ => false,
            }
        }

        fn tag(&self, source: &str, target: &str) -> bool {
            self.calls
                .borrow_mut()
                .push(format!("tag:{source}->{target}"));
            if self.tag_fails {
                return false;
            }
            if let Some(img) = self.by_id.borrow().get(source).cloned() {
                self.tags.borrow_mut().insert(target.to_owned(), img);
                true
            } else {
                false
            }
        }

        fn build(&self, image: &str, context_dir: &Path) -> i32 {
            self.calls.borrow_mut().push(format!(
                "build:{image}:{}",
                context_dir.file_name().unwrap().to_string_lossy()
            ));
            let built = LocalImage {
                id: format!("sha256:built-{image}"),
                regular_etc_targets: true,
            };
            self.by_id
                .borrow_mut()
                .insert(built.id.clone(), built.clone());
            self.tags.borrow_mut().insert(image.to_owned(), built);
            0
        }
    }

    #[test]
    fn parse_inspect_json_reads_id_and_regular_etc_targets_label() {
        let ok_json =
            br#"[{"Id":"sha256:abc","Config":{"Labels":{"org.vm2api.regular-etc-targets":"1"}}}]"#;
        assert_eq!(
            parse_inspect_json(ok_json),
            Some(LocalImage {
                id: "sha256:abc".into(),
                regular_etc_targets: true,
            })
        );

        let missing_label = br#"[{"Id":"sha256:old","Config":{"Labels":{"org.opencontainers.image.version":"24.04"}}}]"#;
        assert_eq!(
            parse_inspect_json(missing_label),
            Some(LocalImage {
                id: "sha256:old".into(),
                regular_etc_targets: false,
            })
        );

        let null_labels = br#"[{"Id":"sha256:null","Config":{"Labels":null}}]"#;
        assert_eq!(
            parse_inspect_json(null_labels),
            Some(LocalImage {
                id: "sha256:null".into(),
                regular_etc_targets: false,
            })
        );
    }

    #[test]
    fn pull_only_restores_compatible_local_image_when_remote_lacks_label() {
        let tag = "ghcr.io/dofastted/kin-os-ubuntu:24.04";
        let docker = FakeDocker::new()
            .with_local(tag, "sha256:good-local", true)
            .with_pull(tag, "sha256:bad-remote", false);

        let args = vec!["--pull-only".into(), "ubuntu".into()];
        let code = run_with(
            &args,
            &SlotEnv::empty(),
            Path::new("/opt/vm2api/docker/kin-os"),
            &docker,
        );

        assert_eq!(code, 0);
        assert_eq!(
            docker.inspect_image(tag),
            Some(LocalImage {
                id: "sha256:good-local".into(),
                regular_etc_targets: true,
            })
        );
        assert_eq!(
            docker.calls.borrow().as_slice(),
            &[
                format!("pull:{tag}"),
                format!("tag:sha256:good-local->{tag}"),
            ]
        );
    }

    #[test]
    fn pull_only_uses_custom_kin_os_registry_and_accepts_compatible_remote() {
        let tag = "ghcr.io/duegin/kin-os-ubuntu:24.04";
        let env = SlotEnv::empty().with("KIN_OS_REGISTRY", "ghcr.io/duegin/");
        let docker = FakeDocker::new()
            .with_local(tag, "sha256:older-good", true)
            .with_pull(tag, "sha256:newer-good", true);

        let args = vec!["--pull-only".into(), "ubuntu".into()];
        let code = run_with(&args, &env, Path::new("/opt/vm2api/docker/kin-os"), &docker);

        assert_eq!(code, 0);
        assert_eq!(
            docker.inspect_image(tag),
            Some(LocalImage {
                id: "sha256:newer-good".into(),
                regular_etc_targets: true,
            })
        );
        assert_eq!(docker.calls.borrow().as_slice(), &[format!("pull:{tag}")]);
    }

    #[test]
    fn pull_without_pull_only_rebuilds_when_remote_lacks_label_and_no_good_local() {
        let tag = "ghcr.io/dofastted/kin-os-ubuntu:24.04";
        let docker = FakeDocker::new().with_pull(tag, "sha256:bad-remote", false);

        let args = vec!["--pull".into(), "ubuntu".into()];
        let code = run_with(
            &args,
            &SlotEnv::empty(),
            Path::new("/opt/vm2api/docker/kin-os"),
            &docker,
        );

        assert_eq!(code, 0);
        assert_eq!(
            docker.inspect_image(tag).map(|i| i.regular_etc_targets),
            Some(true)
        );
        assert_eq!(
            docker.calls.borrow().as_slice(),
            &[format!("pull:{tag}"), format!("build:{tag}:ubuntu-24.04"),]
        );
    }

    #[test]
    fn local_incompatible_image_is_rebuilt_when_not_pull_only() {
        let tag = "ghcr.io/dofastted/kin-os-ubuntu:24.04";
        let docker = FakeDocker::new()
            .with_local(tag, "sha256:bad-local", false)
            .with_pull_failure(tag);

        let args = vec!["--pull".into(), "ubuntu".into()];
        let code = run_with(
            &args,
            &SlotEnv::empty(),
            Path::new("/opt/vm2api/docker/kin-os"),
            &docker,
        );

        assert_eq!(code, 0);
        assert_eq!(
            docker.calls.borrow().as_slice(),
            &[format!("pull:{tag}"), format!("build:{tag}:ubuntu-24.04"),]
        );
    }

    #[test]
    fn pull_failure_preserves_existing_compatible_local_image() {
        let tag = "ghcr.io/dofastted/kin-os-ubuntu:24.04";
        let docker = FakeDocker::new()
            .with_local(tag, "sha256:good-local", true)
            .with_pull_failure(tag);

        let args = vec!["--pull-only".into(), "ubuntu".into()];
        let code = run_with(
            &args,
            &SlotEnv::empty(),
            Path::new("/opt/vm2api/docker/kin-os"),
            &docker,
        );

        assert_eq!(code, 0);
        assert_eq!(
            docker.inspect_image(tag),
            Some(LocalImage {
                id: "sha256:good-local".into(),
                regular_etc_targets: true,
            })
        );
        assert_eq!(docker.calls.borrow().as_slice(), &[format!("pull:{tag}")]);
    }

    #[test]
    fn pull_without_pull_only_rebuilds_if_restoring_previous_tag_fails() {
        let tag = "ghcr.io/dofastted/kin-os-ubuntu:24.04";
        let docker = FakeDocker::new()
            .with_local(tag, "sha256:good-local", true)
            .with_pull(tag, "sha256:bad-remote", false)
            .with_tag_failure();

        let args = vec!["--pull".into(), "ubuntu".into()];
        let code = run_with(
            &args,
            &SlotEnv::empty(),
            Path::new("/opt/vm2api/docker/kin-os"),
            &docker,
        );

        assert_eq!(code, 0);
        assert_eq!(
            docker.inspect_image(tag).map(|i| i.regular_etc_targets),
            Some(true)
        );
        assert_eq!(
            docker.calls.borrow().as_slice(),
            &[
                format!("pull:{tag}"),
                format!("tag:sha256:good-local->{tag}"),
                format!("build:{tag}:ubuntu-24.04"),
            ]
        );
    }
}
