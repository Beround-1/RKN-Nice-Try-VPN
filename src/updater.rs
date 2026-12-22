use crate::{models::UpdateBannerInfo, vpn_engine::VpnEngine};
use anyhow::{Context, Result, ensure};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const REPO: &str = "Beround-1/RKN-Nice-Try-VPN";
const MAX: u64 = 180 * 1024 * 1024;
pub type Slot = Arc<RwLock<Option<UpdateBannerInfo>>>;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    size: u64,
    digest: Option<String>,
}
struct Package {
    version: Version,
    name: String,
    size: u64,
    sha: [u8; 32],
}
impl Package {
    fn url(&self) -> String {
        format!(
            "https://github.com/{REPO}/releases/download/v{}/{}",
            self.version, self.name
        )
    }
    fn verify(&self, bytes: &[u8]) -> bool {
        bytes.len() as u64 == self.size
            && bytes.starts_with(b"MZ")
            && Sha256::digest(bytes)[..] == self.sha
    }
}

fn select(release: Release, current: &Version) -> Result<Option<Package>> {
    ensure!(!release.draft && !release.prerelease, "Тестовый релиз");
    let version = Version::parse(
        release
            .tag_name
            .strip_prefix('v')
            .context("Нет тега версии")?,
    )?;
    ensure!(
        version.pre.is_empty() && version.build.is_empty(),
        "Нестандартный тег"
    );
    if &version <= current {
        return Ok(None);
    }
    let name = format!("RKN-Nice-Try-VPN-Setup-{version}-x64.exe");
    let asset = release
        .assets
        .into_iter()
        .find(|a| a.name == name)
        .context("В релизе нет установщика x64")?;
    ensure!((1..=MAX).contains(&asset.size), "Некорректный размер");
    let digest = asset
        .digest
        .as_deref()
        .and_then(|s| s.strip_prefix("sha256:"))
        .context("Нет SHA-256")?;
    let mut sha = [0; 32];
    hex::decode_to_slice(digest, &mut sha)?;
    Ok(Some(Package {
        version,
        name,
        size: asset.size,
        sha,
    }))
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("RKN-Nice-Try-VPN/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(180))
        .build()?)
}

async fn latest(current: &Version) -> Result<Option<Package>> {
    let release = client()?
        .get(format!(
            "https://api.github.com/repos/{REPO}/releases/latest"
        ))
        .timeout(Duration::from_secs(15))
        .send()
        .await?
        .error_for_status()?
        .json::<Release>()
        .await?;
    select(release, current)
}

pub async fn check(slot: &Slot) -> Result<bool> {
    let pkg = latest(&Version::parse(env!("CARGO_PKG_VERSION"))?).await?;
    let found = pkg.is_some();
    *slot.write().unwrap_or_else(|e| e.into_inner()) = pkg.map(|p| UpdateBannerInfo {
        latest_version: p.version.to_string(),
        release_url: format!("https://github.com/{REPO}/releases/tag/v{}", p.version),
        can_auto_install: true,
        install_phase: "available".into(),
    });
    Ok(found)
}

async fn download(pkg: &Package) -> Result<PathBuf> {
    let mut resp = client()?.get(pkg.url()).send().await?.error_for_status()?;
    ensure!(
        matches!(
            resp.url().host_str(),
            Some(
                "github.com"
                    | "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
            )
        ),
        "Недопустимый источник"
    );
    let mut data = Vec::with_capacity(pkg.size as usize);
    while let Some(chunk) = resp.chunk().await? {
        ensure!(
            data.len() + chunk.len() <= pkg.size as usize,
            "Превышен размер файла"
        );
        data.extend_from_slice(&chunk);
    }
    ensure!(pkg.verify(&data), "Проверка SHA-256 не пройдена");
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| anyhow::anyhow!("Не удалось создать каталог"))?;
    let base = crate::config::app_data_dir().join("updates");
    std::fs::create_dir_all(&base)?;
    let dir = base.join(hex::encode(nonce));
    std::fs::create_dir(&dir)?;
    let path = dir.join(&pkg.name);
    use std::io::Write;
    let mut out = std::fs::File::create_new(&path)?;
    out.write_all(&data)?;
    out.sync_all()?;
    drop(out);
    ensure!(pkg.verify(&std::fs::read(&path)?), "Ошибка записи");
    Ok(path)
}

static BUSY: AtomicBool = AtomicBool::new(false);
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release)
    }
}

pub async fn install(eng: &VpnEngine) -> Result<bool> {
    if BUSY.swap(true, Ordering::AcqRel) {
        return Ok(false);
    }
    let _reset = Reset;
    ensure!(
        !crate::vpn_engine::is_running_as_admin(),
        "Для обновления перезапустите приложение без прав администратора"
    );
    let Some(pkg) = latest(&Version::parse(env!("CARGO_PKG_VERSION"))?)
        .await
        .context("GitHub недоступен или релиз неполный")?
    else {
        eng.push_toast("Установлена актуальная версия", false);
        return Ok(false);
    };
    let answer=rfd::AsyncMessageDialog::new().set_title("Обновление RKN, Nice Try VPN")
 .set_description(format!("Скачать версию {} с GitHub ({:.1} МБ)? После проверки SHA-256 VPN отключится, клиент закроется и откроется мастер установки.",pkg.version,pkg.size as f64/1e6))
 .set_buttons(rfd::MessageButtons::YesNo).show().await;
    if answer != rfd::MessageDialogResult::Yes {
        return Ok(false);
    }
    eng.push_toast("Загружаю обновление с GitHub…", false);
    let path = download(&pkg)
        .await
        .context("Не удалось скачать или проверить установщик. VPN оставлен без изменений")?;
    std::process::Command::new(&path)
        .arg("/CURRENTUSER")
        .spawn()
        .context("Не удалось запустить установщик")?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_policy() {
        let bytes = b"MZtest";
        let sample = || Release {
            tag_name: "v1.3.0".into(),
            draft: false,
            prerelease: false,
            assets: vec![Asset {
                name: "RKN-Nice-Try-VPN-Setup-1.3.0-x64.exe".into(),
                size: 6,
                digest: Some(format!("sha256:{}", hex::encode(Sha256::digest(bytes)))),
            }],
        };
        let current = Version::new(1, 2, 1);
        let pkg = select(sample(), &current).unwrap().unwrap();
        assert!(pkg.verify(bytes));
        assert!(!pkg.verify(b"MZxxxx"));
        assert!(!pkg.verify(b"MZ"));
        assert!(select(sample(), &Version::new(1, 3, 0)).unwrap().is_none());
        assert!(select(sample(), &Version::new(2, 0, 0)).unwrap().is_none());
        let mut r = sample();
        r.prerelease = true;
        assert!(select(r, &current).is_err());
        let mut r = sample();
        r.assets[0].digest = None;
        assert!(select(r, &current).is_err());
        let mut r = sample();
        r.assets[0].name = "other.exe".into();
        assert!(select(r, &current).is_err());
    }
    #[tokio::test]
    #[ignore = "Downloads public installer without executing it"]
    async fn github_download() -> Result<()> {
        ensure!(
            std::env::var_os("VPN_TEST_DATA").is_some(),
            "Use a test directory"
        );
        let pkg = latest(&Version::new(1, 1, 0))
            .await?
            .context("No package")?;
        let path = download(&pkg).await?;
        println!("Verified {}", pkg.name);
        std::fs::remove_file(path)?;
        Ok(())
    }
}
