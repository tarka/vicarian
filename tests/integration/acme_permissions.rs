use std::{os::unix::fs::PermissionsExt, path::Path};

use crate::proxyutils::ProxyBuilder;

fn assert_private_dir(path: &Path) {
    let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o700,
        "directory {} must be mode 0700 (no group/other access), found {mode:04o}",
        path.display()
    );
}

#[tokio::test]
async fn test_acme_directories_are_private() {
    let mut builder = ProxyBuilder::new().await;
    let acme_dir = builder.dir.path().join("acme");

    // Unreachable local ACME URL avoids contacting a real ACME server.
    let config = format!(
        r#"
acme "le-http01" {{
    contact = "admin@example.com"
    provider_url = "https://127.0.0.1:1/dir"
    challenge {{
        type = "http-01"
    }}
    directory = "{}"
}}

listen {{}}

vhost "www.example.com" {{
    tls = "le-http01"

    backend "/" {{
        type = "proxy"
        url = "http://localhost:8080"
    }}
}}
"#,
        acme_dir.display()
    );
    let config_path = builder.dir.path().join("acme_permissions.hcl");
    std::fs::write(&config_path, config).unwrap();
    builder.config = Some(camino::Utf8PathBuf::from_path_buf(config_path).unwrap());

    // Once the proxy is ready, ACME directory creation (at start-up) is complete.
    let _proxy = builder.run().await.unwrap();

    assert_private_dir(&acme_dir);
    assert_private_dir(&acme_dir.join("www.example.com"));
    assert_private_dir(&acme_dir.join("admin@example.com"));
}
