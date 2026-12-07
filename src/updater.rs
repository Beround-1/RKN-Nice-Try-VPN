use std::time::Duration;

use semver::Version;
use serde::Deserialize;

use crate::models::UpdateBannerInfo;

const LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/Beround-1/RKN-Nice-Try-VPN/releases/latest";

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
}

/// Checks GitHub Releases non-blockingly for a newer semver version.
pub async fn check_latest_release() -> Option<UpdateBannerInfo> {
    let client = reqwest::Client::builder()
        .user_agent("RKN-Nice-Try-VPN-Updater/1.1")
        .timeout(Duration::from_secs(8))
        .build()
        .ok()?;

    let resp = client.get(LATEST_RELEASE_API).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }

    let release: GitHubRelease = resp.json().await.ok()?;
    let remote_str = release.tag_name.trim_start_matches(['v', 'V']);
    let current = Version::parse(env!("CARGO_PKG_VERSION")).ok()?;
    let remote = Version::parse(remote_str).ok()?;
    if remote > current {
        Some(UpdateBannerInfo {
            latest_version: remote_str.to_string(),
            release_url: release.html_url,
            can_auto_install: false,
            install_phase: "available".to_string(),
        })
    } else {
        None
    }
}
