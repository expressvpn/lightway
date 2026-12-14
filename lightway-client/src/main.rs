use std::path::PathBuf;

use anyhow::{Context, Result, anyhow};
use futures::future::join_all;
use lightway_core::{Event, EventCallback};
use tokio::sync::mpsc;

use lightway_app_utils::{
    Validate,
    args::{ConfigFormat, LogFormat},
    validate_configuration_file_path,
};
use lightway_client::*;

use lightway_client::config::Config;

struct EventHandler;

impl EventCallback for EventHandler {
    fn event(&mut self, event: lightway_core::Event) {
        match event {
            Event::StateChanged(state) => {
                tracing::debug!("State changed to {:?}", state);
            }
            Event::EncodingStateChanged { enabled } => {
                tracing::debug!("Encoding state changed to {:?}", enabled);
            }
            _ => {}
        }
    }
}

fn generate_config(format: ConfigFormat, config_file: &PathBuf) -> Result<()> {
    println!("Create {format:?} config to {}", config_file.display());

    match format {
        ConfigFormat::Yaml => {
            let default_configs = Config::default();
            let mut file = std::fs::File::create(config_file)?;
            serde_saphyr::to_io_writer(&mut file, &default_configs)?;
        }
        ConfigFormat::JsonSchema => {
            let settings = schemars::generate::SchemaSettings::draft07().with(|s| {
                s.inline_subschemas = true;
            });
            let schema = settings.into_generator().into_root_schema_for::<Config>();
            std::fs::write(config_file, serde_json::to_string_pretty(&schema)?)?;
        }
    }

    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    if let Some(config_format) = Config::cli_options().generate {
        return match Config::cli_options().config_file {
            Some(ref path) => generate_config(config_format, path),
            None => Err(anyhow!("Please provide path via --config-file to write")),
        };
    }

    // Reported before the config is read: the ARMv8 crypto dispatch depends on
    // the binary and the CPU, not on any setting, and this way it is on record
    // even when the config turns out to be unusable. It goes straight to
    // stderr because the tracing subscriber is not up yet - its level comes
    // from the config we are about to load.
    #[cfg(all(feature = "wolfssl", target_arch = "aarch64"))]
    match lightway_core::wolfssl_hw_crypto() {
        Some(hw) => eprintln!("wolfSSL ARMv8 crypto dispatch: {hw}"),
        None => eprintln!("wolfSSL ARMv8 crypto dispatch: unknown"),
    }

    let (mut config, startup_logs) = Config::load(None).await?;

    validate_configuration_file_path(&config.config_file, Validate::OwnerOnly).with_context(
        || {
            format!(
                "Invalid configuration file {}",
                config.config_file.display()
            )
        },
    )?;

    // NOTE:
    // RootCertificate of TLS library is not a self handled Struct
    // we need keep the PathBuf live outside
    let mut _root_ca_cert_path: Option<PathBuf> = None;

    let level: tracing::level_filters::LevelFilter = config.log_level.into();
    let filter = tracing_subscriber::EnvFilter::builder()
        .with_default_directive(level.into())
        // https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.Builder.html#method.with_regex
        // recommends to disable REGEX when using envfilter from untrusted sources
        .with_regex(false)
        .with_env_var("LW_CLIENT_RUST_LOG")
        .from_env_lossy();
    let fmt = tracing_subscriber::fmt().with_env_filter(filter);

    LogFormat::Full.init_with_env_filter(fmt);

    for log in startup_logs {
        tracing::debug!("{log}");
    }

    let (ctrlc_tx, mut ctrlc_rx) = tokio::sync::oneshot::channel();

    #[cfg(unix)]
    {
        tokio::spawn(async move {
            let mut sigint =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    .expect("Failed to register SIGINT handler");
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("Failed to register SIGTERM handler");
            tokio::select! {
                _ = sigint.recv() => {}
                _ = sigterm.recv() => {}
            }
            let _ = ctrlc_tx.send(());
        });
    }

    #[cfg(windows)]
    {
        let ctrlc_tx = std::sync::Mutex::new(Some(ctrlc_tx));
        ctrlc::set_handler(move || {
            if let Some(tx) = ctrlc_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
        })?;
    }

    let config_reload_signal = spawn_reload_event_handler(&config, config.config_file.clone());

    let servers = config.take_servers()?;

    let client_config = lightway_client::ClientConfig::<()>::try_from_reload_sig_and_config(
        config_reload_signal,
        config,
    )?;

    let conn_confs = join_all(servers.into_iter().map(|c| {
        ClientConnectionConfig::try_from_event_handler_and_connection_config(Some(EventHandler), c)
    }));
    let conn_confs = tokio::select! {
        results = conn_confs => {
            results.into_iter()
                .flat_map(|result| result.map_err(|e| tracing::error!("{e}")))
                .collect::<Vec<_>>()
        }
        _ = &mut ctrlc_rx => {
            tracing::info!("Ctrl-C received, exiting...");
            // `lookup_host` uses `spawn_blocking`, and the executor will still wait for the tasks
            // to finish before exiting. Instead of waiting for the resolution to fail, we exit
            // manually.
            std::process::exit(0);
        }
    };

    client(client_config, ctrlc_rx, conn_confs)
        .await
        .map(|_| ())
}

#[cfg(any(unix, windows))]
async fn reload_config(path: &PathBuf) -> Option<Config> {
    let (config, logs) = Config::load(Some(path))
        .await
        .map_err(|e| tracing::error!("Failed to reload config: {e}"))
        .ok()?;
    for log in logs {
        tracing::debug!("{log}");
    }
    Some(config)
}

#[cfg(any(unix, windows))]
fn warn_non_reloadable_changes(old: &Config, new: &Config) {
    /// Mask reloadable fields so only non-reloadable differences remain.
    /// Clone old, overwrite listed fields with new's values, then compare to new.
    /// Any remaining difference means a non-reloadable field changed.
    macro_rules! mask_reloadable {
        ($old:expr, $new:expr, $($field:ident),+ $(,)?) => {{
            let mut masked = $old.clone();
            $(masked.$field = $new.$field.clone();)+
            masked
        }};
    }

    if old == new {
        return;
    }

    // List ONLY the fields that CAN be reloaded at runtime.
    // Everything else is automatically caught by the PartialEq check.
    let masked = mask_reloadable!(old, new, log_level, enable_inside_pkt_encoding);

    if masked != *new {
        tracing::warn!("Non-reloadable config fields changed (requires restart to take effect)");
    }
}

#[cfg(unix)]
fn spawn_reload_event_handler(
    config: &Config,
    config_file: PathBuf,
) -> Option<mpsc::Receiver<ReloadableClientConfig>> {
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .expect("Failed to register SIGHUP handler");

    let initial = config.clone();

    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        let mut prev = ReloadableClientConfig::from(&initial);
        let mut prev_config = initial;

        while sighup.recv().await.is_some() {
            tracing::info!("SIGHUP received, reloading config");

            let Some(new_config) = reload_config(&config_file).await else {
                continue;
            };

            warn_non_reloadable_changes(&prev_config, &new_config);

            let current = ReloadableClientConfig::from(&new_config);
            prev_config = new_config;

            if current == prev {
                tracing::info!("Config unchanged, skipping reload");
                continue;
            }

            let delta = current.delta(&prev);
            prev = current;

            if tx.send(delta).await.is_err() {
                break;
            }
        }
    });
    Some(rx)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn spawn_reload_event_handler(
    config: &Config,
    config_file: PathBuf,
) -> Option<mpsc::Receiver<ReloadableClientConfig>> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, WAIT_OBJECT_0, WAIT_TIMEOUT},
        System::Threading::{CreateEventW, WaitForSingleObject},
    };

    const EVENT_NAME: &str = "Global\\LightwayConfigReload";

    // Bound the wait so a shutting-down runtime isn't stuck joining this blocking
    // thread forever: dropping the Tokio runtime waits for any in-flight
    // `spawn_blocking` call to return, and `WaitForSingleObject(..., INFINITE)`
    // never would on its own.
    const WAIT_TIMEOUT_MS: u32 = 5_000;

    let wide_name: Vec<u16> = EVENT_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: CreateEventW with valid null-terminated wide string.
    let handle = unsafe { CreateEventW(std::ptr::null(), 0, 0, wide_name.as_ptr()) };
    if handle.is_null() {
        tracing::error!("Failed to create reload event");
        return None;
    }

    let initial = config.clone();
    let (tx, rx) = mpsc::channel(1);

    #[derive(Clone, Copy)]
    struct SendHandle(windows_sys::Win32::Foundation::HANDLE);

    impl SendHandle {
        fn raw(self) -> windows_sys::Win32::Foundation::HANDLE {
            self.0
        }
    }

    // SAFETY: The handle is only used from one thread at a time (the blocking thread).
    unsafe impl Send for SendHandle {}

    let send_handle = SendHandle(handle);

    tokio::spawn(async move {
        let mut prev = ReloadableClientConfig::from(&initial);
        let mut prev_config = initial;

        loop {
            let h = send_handle;
            let wait_result = tokio::task::spawn_blocking(move || {
                // SAFETY: handle was created above, is valid
                unsafe { WaitForSingleObject(h.raw(), WAIT_TIMEOUT_MS) }
            })
            .await;

            match wait_result {
                Ok(WAIT_OBJECT_0) => {}
                Ok(WAIT_TIMEOUT) => continue,
                Ok(code) => {
                    tracing::error!("WaitForSingleObject returned unexpected code: {code}");
                    break;
                }
                Err(e) => {
                    tracing::error!("spawn_blocking panicked: {e}");
                    break;
                }
            }

            tracing::info!("Reload event signaled, reloading config");

            let Some(new_config) = reload_config(&config_file).await else {
                continue;
            };

            warn_non_reloadable_changes(&prev_config, &new_config);

            let current = ReloadableClientConfig::from(&new_config);
            prev_config = new_config;

            if current == prev {
                tracing::info!("Config unchanged, skipping reload");
                continue;
            }

            let delta = current.delta(&prev);
            prev = current;

            if tx.send(delta).await.is_err() {
                break;
            }
        }

        // SAFETY: handle was created above, owned by us
        unsafe { CloseHandle(send_handle.raw()) };
    });

    Some(rx)
}

#[cfg(not(any(unix, windows)))]
fn spawn_reload_event_handler(
    _config: &Config,
    _config_file: PathBuf,
) -> Option<mpsc::Receiver<ReloadableClientConfig>> {
    None
}
