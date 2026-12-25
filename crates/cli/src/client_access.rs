use std::{
    collections::BTreeMap,
    env, fs,
    io::{self, Write},
    net::Ipv4Addr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use macluster_core::config::{ClusterConfig, ShareConfig, Transport};
use macluster_core::storage_uri::StorageProtocol;
use macluster_protocol::identifiers::Id128;

use crate::node_admin::{NfsExportRequest, ensure_nfs_exports, remove_managed_nfs_exports};

pub(crate) fn current_ssh_client_ipv4() -> Result<String, String> {
    for key in ["SSH_CONNECTION", "SSH_CLIENT"] {
        if let Some(value) = env::var_os(key)
            && let Ok(ip) = parse_ssh_client_ipv4(value.to_string_lossy().as_ref())
        {
            return Ok(ip);
        }
    }
    Err("cannot determine the remote login client's IPv4 address from the SSH session".into())
}

fn parse_ssh_client_ipv4(value: &str) -> Result<String, String> {
    let fields = value.split_whitespace().collect::<Vec<_>>();
    let ip = fields
        .first()
        .and_then(|value| value.parse::<Ipv4Addr>().ok())
        .ok_or_else(|| "SSH client address is not an IPv4 address".to_owned())?;
    if ip.is_unspecified() || ip.is_loopback() {
        return Err("SSH client address must be a usable cluster IPv4 address".into());
    }
    Ok(ip.to_string())
}

fn client_requests(
    config: &ClusterConfig,
    client_id: &str,
    client_ip: &str,
) -> Result<BTreeMap<String, Vec<NfsExportRequest>>, String> {
    validate_client_id(client_id)?;
    validate_client_ip(client_ip)?;

    let mut grouped = BTreeMap::new();
    let primary_server = config
        .nodes
        .get(config.storage_server.as_str())
        .ok_or_else(|| {
            format!(
                "NFS storage server '{}' is not configured",
                config.storage_server
            )
        })?;
    if primary_server.transport != Transport::Storage && primary_server.host != client_ip {
        grouped
            .entry(config.storage_server.to_string())
            .or_insert_with(Vec::new)
            .push(NfsExportRequest {
                root: config.primary_source_root().to_string_lossy().into_owned(),
                client_ip: client_ip.to_owned(),
                share_uuid: config.share_uuid.to_ascii_lowercase(),
                node_id: client_id.to_owned(),
            });
    }
    for share in config.shares.values() {
        if share.protocol != StorageProtocol::Nfs {
            continue;
        }
        let server = config
            .nodes
            .get(share.server.as_str())
            .ok_or_else(|| format!("NFS storage server '{}' is not configured", share.server))?;
        if server.transport == Transport::Storage || server.host == client_ip {
            continue;
        }
        grouped
            .entry(share.server.to_string())
            .or_insert_with(Vec::new)
            .push(NfsExportRequest {
                root: share.source_root.to_string_lossy().into_owned(),
                client_ip: client_ip.to_owned(),
                share_uuid: share.share_uuid.to_ascii_lowercase(),
                node_id: client_id.to_owned(),
            });
    }
    Ok(grouped)
}

fn validate_client_id(client_id: &str) -> Result<(), String> {
    if client_id.is_empty()
        || client_id.len() > 64
        || !client_id
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !client_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err("client NFS identity is invalid".into());
    }
    Ok(())
}

fn validate_client_ip(client_ip: &str) -> Result<(), String> {
    client_ip
        .parse::<Ipv4Addr>()
        .map(|_| ())
        .map_err(|_| "client NFS address is not an IPv4 address".to_owned())
}

pub(crate) fn authorize_client(
    config: &ClusterConfig,
    client_id: &str,
    client_ip: &str,
) -> Result<(), String> {
    for (server_id, requests) in client_requests(config, client_id, client_ip)? {
        let server = config
            .nodes
            .get(&server_id)
            .ok_or_else(|| format!("NFS storage server '{server_id}' is not configured"))?;
        if server.transport == Transport::Storage {
            continue;
        }
        let (_, result) = ensure_nfs_exports(server, &requests, &Id128::random().to_string());
        result.map_err(|error| {
            format!(
                "could not authorize login client {client_ip} for {server_id} NFS storage: {error}"
            )
        })?;
    }
    Ok(())
}

pub(crate) fn revoke_client(
    config: &ClusterConfig,
    client_id: &str,
    client_ip: &str,
) -> Result<(), String> {
    for (server_id, requests) in client_requests(config, client_id, client_ip)? {
        let server = config
            .nodes
            .get(&server_id)
            .ok_or_else(|| format!("NFS storage server '{server_id}' is not configured"))?;
        if server.transport == Transport::Storage {
            continue;
        }
        remove_managed_nfs_exports(server, &requests, &Id128::random().to_string()).map_err(
            |error| {
                format!(
                    "could not revoke login client {client_ip} from {server_id} NFS storage: {error}"
                )
            },
        )?;
    }
    Ok(())
}

fn client_network_root(state_dir: &Path) -> PathBuf {
    state_dir.join("client-networks")
}

fn client_network_path(state_dir: &Path, client_id: &str) -> Result<PathBuf, String> {
    validate_client_id(client_id)?;
    Ok(client_network_root(state_dir).join(format!("{client_id}.ip")))
}

fn read_registered_address(state_dir: &Path, client_id: &str) -> Result<Option<String>, String> {
    let path = client_network_path(state_dir, client_id)?;
    match fs::read_to_string(&path) {
        Ok(value) => {
            let value = value.trim().to_owned();
            validate_client_ip(&value)?;
            Ok(Some(value))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!(
            "cannot read login-client network registration {}: {error}",
            path.display()
        )),
    }
}

fn write_registered_address(
    state_dir: &Path,
    client_id: &str,
    client_ip: &str,
) -> Result<(), String> {
    validate_client_ip(client_ip)?;
    let root = client_network_root(state_dir);
    fs::create_dir_all(&root).map_err(|error| {
        format!(
            "cannot create login-client network registry {}: {error}",
            root.display()
        )
    })?;
    let metadata = fs::symlink_metadata(&root)
        .map_err(|error| format!("cannot inspect login-client registry: {error}"))?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err("login-client network registry is unsafe".into());
    }
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("cannot secure login-client registry: {error}"))?;
    let path = client_network_path(state_dir, client_id)?;
    let temporary = root.join(format!(".{client_id}-{}", Id128::random()));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| format!("cannot create login-client registration: {error}"))?;
        writeln!(file, "{client_ip}")
            .map_err(|error| format!("cannot write login-client registration: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("cannot save login-client registration: {error}"))?;
        fs::rename(&temporary, &path)
            .map_err(|error| format!("cannot install login-client registration: {error}"))
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

pub(crate) fn registered_client_share_requests(
    state_dir: &Path,
    share: &ShareConfig,
) -> Result<Vec<NfsExportRequest>, String> {
    let root = client_network_root(state_dir);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(format!(
                "cannot inspect login-client network registry {}: {error}",
                root.display()
            ));
        }
    };
    let mut requests = Vec::new();
    for entry in entries {
        let path = entry
            .map_err(|error| format!("cannot inspect login-client registry: {error}"))?
            .path();
        if path.extension().and_then(|value| value.to_str()) != Some("ip") {
            continue;
        }
        let client_id = path
            .file_stem()
            .and_then(|value| value.to_str())
            .ok_or_else(|| "login-client registry has a non-UTF-8 identity".to_owned())?;
        let client_ip = read_registered_address(state_dir, client_id)?
            .ok_or_else(|| format!("login-client registry entry {} disappeared", path.display()))?;
        requests.push(NfsExportRequest {
            root: share.source_root.to_string_lossy().into_owned(),
            client_ip,
            share_uuid: share.share_uuid.to_ascii_lowercase(),
            node_id: client_id.to_owned(),
        });
    }
    requests.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    Ok(requests)
}

pub(crate) fn authorize_registered_client(
    config: &ClusterConfig,
    state_dir: &Path,
    client_id: &str,
    current_ip: &str,
) -> Result<(), String> {
    if let Some(previous_ip) = read_registered_address(state_dir, client_id)?
        && previous_ip != current_ip
    {
        revoke_client(config, client_id, &previous_ip)?;
    }
    authorize_client(config, client_id, current_ip)?;
    write_registered_address(state_dir, client_id, current_ip)
}

pub(crate) fn replace_registered_client_address(
    config: &ClusterConfig,
    state_dir: &Path,
    client_id: &str,
    fallback_previous_ip: &str,
    current_ip: &str,
) -> Result<(), String> {
    let registered = read_registered_address(state_dir, client_id)?;
    let previous = registered.as_deref().unwrap_or(fallback_previous_ip);
    if !previous.is_empty() && previous != current_ip {
        revoke_client(config, client_id, previous)?;
    }
    authorize_client(config, client_id, current_ip)?;
    write_registered_address(state_dir, client_id, current_ip)
}

pub(crate) fn revoke_client_at_current_address(
    config: &ClusterConfig,
    state_dir: &Path,
    client_id: &str,
    recorded_ip: &str,
) -> Result<(), String> {
    let registered_ip = read_registered_address(state_dir, client_id)?;
    let current_ip = current_ssh_client_ipv4().ok();
    let mut addresses = vec![recorded_ip.to_owned()];
    if let Some(ip) = registered_ip {
        addresses.push(ip);
    }
    if let Some(ip) = current_ip {
        addresses.push(ip);
    }
    addresses.sort();
    addresses.dedup();
    for address in addresses.into_iter().filter(|address| !address.is_empty()) {
        revoke_client(config, client_id, &address)?;
    }
    let path = client_network_path(state_dir, client_id)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "cannot remove login-client network registration: {error}"
        )),
    }
}

pub(crate) fn revoke_all_registered_clients_with_nodes(
    config: &ClusterConfig,
    state_dir: &Path,
    prepared_nodes: &BTreeMap<String, macluster_core::config::NodeConfig>,
) -> Result<usize, String> {
    let root = client_network_root(state_dir);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => {
            return Err(format!(
                "cannot inspect login-client network registry {}: {error}",
                root.display()
            ));
        }
    };
    let mut revoked = 0;
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!(
                "cannot inspect login-client registry {}: {error}",
                root.display()
            )
        })?;
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some("ip") {
            continue;
        }
        let client_id = path
            .file_stem()
            .and_then(|value| value.to_str())
            .ok_or_else(|| "login-client registry has a non-UTF-8 identity".to_owned())?;
        let client_ip = read_registered_address(state_dir, client_id)?
            .ok_or_else(|| format!("login-client registry entry {} disappeared", path.display()))?;
        for (server_id, requests) in client_requests(config, client_id, &client_ip)? {
            let server = storage_server_for_revocation(config, prepared_nodes, &server_id)?;
            if server.transport == Transport::Storage {
                continue;
            }
            remove_managed_nfs_exports(server, &requests, &Id128::random().to_string()).map_err(
                |error| {
                    format!(
                        "could not revoke login client {client_ip} from {server_id} NFS storage: {error}"
                    )
                },
            )?;
        }
        fs::remove_file(&path).map_err(|error| {
            format!(
                "cannot remove login-client registry entry {}: {error}",
                path.display()
            )
        })?;
        revoked += 1;
    }
    Ok(revoked)
}

fn storage_server_for_revocation<'a>(
    config: &'a ClusterConfig,
    prepared_nodes: &'a BTreeMap<String, macluster_core::config::NodeConfig>,
    server_id: &str,
) -> Result<&'a macluster_core::config::NodeConfig, String> {
    prepared_nodes
        .get(server_id)
        .or_else(|| config.nodes.get(server_id))
        .ok_or_else(|| format!("NFS storage server '{server_id}' is not configured"))
}

pub(crate) fn forget_registered_client(state_dir: &Path, client_id: &str) -> Result<(), String> {
    let path = client_network_path(state_dir, client_id)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "cannot remove login-client network registration: {error}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, os::unix::fs::PermissionsExt};

    use macluster_core::config::ClusterConfig;
    use macluster_protocol::identifiers::Id128;

    use super::{
        client_requests, forget_registered_client, parse_ssh_client_ipv4, read_registered_address,
        registered_client_share_requests, revoke_all_registered_clients_with_nodes,
        storage_server_for_revocation, write_registered_address,
    };

    #[test]
    fn ssh_connection_uses_only_a_usable_ipv4_client_address() {
        assert_eq!(
            parse_ssh_client_ipv4("192.0.2.10 51000 192.0.2.1 22").unwrap(),
            "192.0.2.10"
        );
        assert!(parse_ssh_client_ipv4("2001:db8::10").is_err());
        assert!(parse_ssh_client_ipv4("127.0.0.1 51000 127.0.0.1 22").is_err());
    }

    #[test]
    fn client_requests_cover_primary_and_every_named_share() {
        let config = ClusterConfig::parse(
            r#"
[cluster]
name = "client-access"
login_node = "login"
default_queue = "compute"
shared_root = "/Users/Shared/macluster"
share_uuid = "f779bcf5-ea85-5caa-9579-74b395f3cce5"
storage_server = "login"
protocol_version = 1

[queues.compute]
nodes = ["worker"]
scheduler = "fifo"

[nodes.login]
host = "192.0.2.1"
transport = "local"
machine_uuid = "4c0f4722-1130-50cf-ae36-55ff1abb5146"
execution_uid = 501

[nodes.worker]
host = "192.0.2.2"
transport = "ssh"

[nodes.nas]
host = "192.0.2.20"
transport = "storage"

[shares.tools]
server = "login"
source_root = "/Users/Shared/tools"
mount_root = "/Users/Shared/tools"
share_uuid = "82d02835-f6ab-52b4-aaab-f90cafde9981"

[shares.smb-data]
protocol = "smb"
server = "nas"
source_root = "/data"
mount_root = "/Volumes/data"
share_uuid = "55fb9b02-ce96-5a69-8ad3-356563eff27b"
smb_user = "smb-user"
"#,
        )
        .unwrap();
        let grouped = client_requests(&config, "client-test", "192.0.2.10").unwrap();
        let requests = grouped.get("login").unwrap();
        assert_eq!(requests.len(), 2);
        assert!(
            requests
                .iter()
                .all(|request| request.client_ip == "192.0.2.10")
        );
        assert!(requests.iter().any(|request| {
            request.root == "/Users/Shared/macluster"
                && request.share_uuid == "f779bcf5-ea85-5caa-9579-74b395f3cce5"
        }));
        assert!(requests.iter().any(|request| {
            request.root == "/Users/Shared/tools"
                && request.share_uuid == "82d02835-f6ab-52b4-aaab-f90cafde9981"
        }));
        assert!(
            requests
                .iter()
                .all(|request| !request.root.contains("/data")),
            "SMB mappings must not create NFS export requests"
        );
    }

    #[test]
    fn reset_client_revocation_uses_the_prepared_ssh_transport() {
        let config = ClusterConfig::parse(
            r#"
[cluster]
name = "client-access"
login_node = "login"
default_queue = "compute"
shared_root = "/Users/Shared/macluster"
share_uuid = "f779bcf5-ea85-5caa-9579-74b395f3cce5"
storage_server = "login"
protocol_version = 1

[queues.compute]
nodes = []
scheduler = "fifo"

[nodes.login]
host = "192.0.2.1"
transport = "local"
machine_uuid = "4c0f4722-1130-50cf-ae36-55ff1abb5146"
execution_uid = 501
"#,
        )
        .unwrap();
        let mut repaired = config.nodes["login"].clone();
        repaired.ssh_identity_file = Some("/tmp/macluster-reset-key".into());
        let prepared = BTreeMap::from([("login".into(), repaired)]);

        let selected = storage_server_for_revocation(&config, &prepared, "login").unwrap();

        assert_eq!(
            selected.ssh_identity_file.as_deref(),
            Some("/tmp/macluster-reset-key")
        );
    }

    #[test]
    fn client_requests_skip_storage_hosted_by_the_client_itself() {
        let config = ClusterConfig::parse(
            r#"
[cluster]
name = "client-access"
login_node = "login"
default_queue = "compute"
shared_root = "/Users/Shared/macluster"
share_uuid = "f779bcf5-ea85-5caa-9579-74b395f3cce5"
storage_server = "login"
protocol_version = 1

[queues.compute]
nodes = ["worker"]
scheduler = "fifo"

[nodes.login]
host = "192.0.2.1"
transport = "local"
machine_uuid = "4c0f4722-1130-50cf-ae36-55ff1abb5146"
execution_uid = 501

[nodes.worker]
host = "192.0.2.2"
transport = "ssh"

[shares.tools]
server = "login"
source_root = "/Users/Shared/tools"
mount_root = "/Users/Shared/tools"
share_uuid = "82d02835-f6ab-52b4-aaab-f90cafde9981"

[shares.local-disk]
server = "worker"
source_root = "/Volumes/data"
mount_root = "/Volumes/data"
share_uuid = "55fb9b02-ce96-5a69-8ad3-356563eff27b"
"#,
        )
        .unwrap();

        let same_host = client_requests(&config, "client-test", "192.0.2.2").unwrap();
        assert_eq!(
            same_host.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["login"]
        );
        assert_eq!(same_host["login"].len(), 2);

        let other_host = client_requests(&config, "client-test", "192.0.2.10").unwrap();
        assert!(other_host.contains_key("login"));
        assert!(other_host.contains_key("worker"));
    }

    #[test]
    fn client_network_registration_persists_the_current_address_privately() {
        let state =
            std::env::temp_dir().join(format!("macluster-client-network-{}", Id128::random()));
        write_registered_address(&state, "client-test", "192.0.2.10").unwrap();
        assert_eq!(
            read_registered_address(&state, "client-test")
                .unwrap()
                .as_deref(),
            Some("192.0.2.10")
        );
        let path = state.join("client-networks/client-test.ip");
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        forget_registered_client(&state, "client-test").unwrap();
        assert_eq!(
            read_registered_address(&state, "client-test").unwrap(),
            None
        );
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn registered_clients_are_included_in_share_export_cleanup() {
        let state =
            std::env::temp_dir().join(format!("macluster-client-share-{}", Id128::random()));
        write_registered_address(&state, "client-test", "192.0.2.10").unwrap();
        let config = ClusterConfig::parse(
            r#"
[cluster]
name = "client-share"
login_node = "login"
default_queue = "compute"
shared_root = "/Users/Shared/macluster"
share_uuid = "f779bcf5-ea85-5caa-9579-74b395f3cce5"
storage_server = "login"
protocol_version = 1

[queues.compute]
nodes = []
scheduler = "fifo"

[nodes.login]
host = "192.0.2.1"
transport = "local"
machine_uuid = "4c0f4722-1130-50cf-ae36-55ff1abb5146"
execution_uid = 501

[shares.tools]
server = "login"
source_root = "/Users/Shared/tools"
mount_root = "/Users/Shared/tools"
share_uuid = "82d02835-f6ab-52b4-aaab-f90cafde9981"
"#,
        )
        .unwrap();
        let requests = registered_client_share_requests(&state, &config.shares["tools"]).unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].node_id, "client-test");
        assert_eq!(requests[0].client_ip, "192.0.2.10");
        std::fs::remove_dir_all(state).unwrap();
    }

    #[test]
    fn client_requests_skip_external_storage_nfs_shares() {
        let config = ClusterConfig::parse(
            r#"
[cluster]
name = "client-access"
login_node = "login"
default_queue = "compute"
shared_root = "/Users/Shared/macluster"
share_uuid = "f779bcf5-ea85-5caa-9579-74b395f3cce5"
storage_server = "login"
protocol_version = 1

[queues.compute]
nodes = ["worker"]
scheduler = "fifo"

[nodes.login]
host = "192.0.2.1"
transport = "local"
machine_uuid = "4c0f4722-1130-50cf-ae36-55ff1abb5146"
execution_uid = 501

[nodes.worker]
host = "192.0.2.2"
transport = "ssh"

[nodes.nas-external]
host = "192.0.2.5"
transport = "storage"

[shares.nas-nfs]
protocol = "nfs"
server = "nas-external"
source_root = "/export/data"
mount_root = "/Users/Shared/nas-data"
share_uuid = "55fb9b02-ce96-5a69-8ad3-356563eff27b"
"#,
        )
        .unwrap();

        let grouped = client_requests(&config, "client-test", "192.0.2.10").unwrap();
        assert_eq!(
            grouped.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["login"]
        );
        assert!(!grouped.contains_key("nas-external"));
    }

    #[test]
    fn revoke_all_registered_clients_skips_external_storage_nfs_shares() {
        let state = std::env::temp_dir().join(format!(
            "macluster-client-revoke-storage-{}",
            Id128::random()
        ));
        write_registered_address(&state, "login-client", "192.0.2.1").unwrap();
        let config = ClusterConfig::parse(
            r#"
[cluster]
name = "client-access"
login_node = "login"
default_queue = "compute"
shared_root = "/Users/Shared/macluster"
share_uuid = "f779bcf5-ea85-5caa-9579-74b395f3cce5"
storage_server = "login"
protocol_version = 1

[queues.compute]
nodes = []
scheduler = "fifo"

[nodes.login]
host = "192.0.2.1"
transport = "local"
machine_uuid = "4c0f4722-1130-50cf-ae36-55ff1abb5146"
execution_uid = 501

[nodes.nas-external]
host = "192.0.2.5"
transport = "storage"

[shares.nas-nfs]
protocol = "nfs"
server = "nas-external"
source_root = "/export/data"
mount_root = "/Users/Shared/nas-data"
share_uuid = "55fb9b02-ce96-5a69-8ad3-356563eff27b"
"#,
        )
        .unwrap();

        let revoked =
            revoke_all_registered_clients_with_nodes(&config, &state, &BTreeMap::new()).unwrap();
        assert_eq!(revoked, 1);
        assert_eq!(
            read_registered_address(&state, "login-client").unwrap(),
            None
        );
        std::fs::remove_dir_all(state).unwrap();
    }
}
