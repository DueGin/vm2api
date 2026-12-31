//! Docker guest image contract and read-only runtime checks shared by both boot paths.
use std::time::Duration;

use serde_json::{Value, json};

use crate::docker_api::ContainerDetails;
use crate::docker_engine::{DockerConnector, Engine, ExecCaptured, ExecSpec};
use crate::json_bridge::to_serde;

pub const REGULAR_ETC_TARGETS_LABEL: &str = "org.vm2api.regular-etc-targets";
pub const ETC_TARGETS: [&str; 3] = ["os-release", "localtime", "timezone"];
pub const MISSING_LABEL: &str =
    "Docker 镜像缺少 org.vm2api.regular-etc-targets=1，请先更新槽位基础镜像";

// Only a fixed exit code and the kernel release leave the guest. Compare the timezone
// files with the container's own tzdata. UTC is a valid configured timezone.
const CHECK: &str = r#"
uname -r || exit 1
for f in /etc/os-release /etc/localtime /etc/timezone; do
    [ -f "$f" ] && [ -s "$f" ] && [ ! -L "$f" ] || exit 10
done
case "$TZ" in ''|/*|*..*|*[!a-zA-Z0-9_/+.-]*) exit 11 ;; esac
[ "$(cat /etc/timezone)" = "$TZ" ] || exit 11
zone="/usr/share/zoneinfo/$TZ"
[ -f "$zone" ] || exit 12
if command -v cmp >/dev/null 2>&1; then
    cmp -s /etc/localtime "$zone" || exit 13
else
    command -v python3 >/dev/null 2>&1 || exit 12
    python3 -IS -c 'import filecmp, sys; sys.exit(0 if filecmp.cmp("/etc/localtime", sys.argv[1], shallow=False) else 13)' "$zone"
fi
"#;

/// Missing or unreadable inspection data must never produce a clean audit.
pub async fn inspect<C: DockerConnector>(
    engine: &Engine<C>,
    container: Option<&ContainerDetails>,
) -> Value {
    let Some(container) = container else {
        return json!({"ok":false, "warnings":["container_inspect_unavailable"]});
    };
    let spec = ExecSpec {
        cmd: vec!["/bin/sh".into(), "-c".into(), CHECK.into()],
        ..Default::default()
    };
    let probe = engine
        .exec_capture(&container.id, &spec, Duration::from_secs(1), 512)
        .await;
    report(container, probe.as_ref().ok())
}

fn report(container: &ContainerDetails, probe: Option<&ExecCaptured>) -> Value {
    let mut warnings = Vec::new();
    if !container.regular_etc_targets {
        warnings.push("image_missing_regular_etc_targets".to_owned());
    }
    let mounts = container.inspected.mounts.as_ref().map(to_serde);
    for name in ETC_TARGETS {
        let dest = format!("/etc/{name}");
        let bound = mounts.as_ref().and_then(Value::as_array).is_some_and(|ms| {
            ms.iter()
                .any(|m| m["Destination"] == dest && m["Type"] == "bind" && m["RW"] == false)
        });
        if !bound {
            warnings.push(format!("readonly_bind_missing:{dest}"));
        }
    }
    let kernel = probe
        .map(|p| p.stdout_text().trim().to_owned())
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
        });
    match probe.map(|p| p.exit_code) {
        Some(0) if kernel.is_some() => {}
        Some(10) => warnings.push("invalid_etc_file".into()),
        Some(11) => warnings.push("timezone_mismatch".into()),
        Some(12) => warnings.push("tzdata_check_unavailable".into()),
        Some(13) => warnings.push("localtime_mismatch".into()),
        _ => warnings.push("guest_check_unavailable".into()),
    }
    let image_id = &container.inspected.info.image_id;
    if image_id.is_none() {
        warnings.push("image_id_missing".into());
    }
    json!({"ok": warnings.is_empty(), "warnings": warnings, "image_id":image_id,
        "regular_etc_targets":container.regular_etc_targets, "guest_kernel":kernel})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docker_engine::container_details;
    use crate::json_bridge::from_serde;

    #[test]
    fn readonly_mounts_and_guest_checks_are_independent() {
        let mut doc = json!({"Image":"sha256:abc", "Config":{"Labels":{(REGULAR_ETC_TARGETS_LABEL):"1"}},
            "Mounts":ETC_TARGETS.map(|n| json!({"Destination": format!("/etc/{n}"),"Type":"bind","RW":false}))});
        let check = |doc: &Value, code| {
            report(
                &container_details("test", &from_serde(doc), ""),
                Some(&ExecCaptured {
                    exit_code: code,
                    stdout: b"6.8.0-test\n".to_vec(),
                    ..Default::default()
                }),
            )
        };
        assert_eq!(check(&doc, 0)["ok"], true);
        assert_eq!(check(&doc, 13)["warnings"], json!(["localtime_mismatch"]));
        doc["Mounts"][1]["RW"] = json!(true);
        doc["Config"]["Labels"] = Value::Null;
        assert_eq!(
            check(&doc, 0)["warnings"],
            json!([
                "image_missing_regular_etc_targets",
                "readonly_bind_missing:/etc/localtime"
            ])
        );
    }
}
