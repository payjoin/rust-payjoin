#[cfg(feature = "_manual-tls")]
mod e2e {
    use std::process::{ExitStatus, Stdio};
    use std::str::FromStr;

    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    use payjoin::bitcoin::{Amount, Txid};
    use payjoin_test_utils::{init_bitcoind_sender_receiver, BoxError};
    use tempfile::tempdir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::process::{Child, Command};

    async fn terminate(mut child: tokio::process::Child) -> tokio::io::Result<ExitStatus> {
        let pid = child.id().expect("Failed to get child PID");
        kill(Pid::from_raw(pid as i32), Signal::SIGINT)?;
        // wait for child process to exit completely
        child.wait().await
    }

    const RECEIVE_SATS: &str = "54321";

    /// Helper function to extract BIP21 URI from receiver stdout
    async fn get_bip21_from_receiver(mut cli_receiver: tokio::process::Child) -> String {
        let mut stdout =
            cli_receiver.stdout.take().expect("failed to take stdout of child process");
        let bip21 = wait_for_stdout_match(&mut stdout, |line| {
            line.to_ascii_uppercase().starts_with("BITCOIN")
        })
        .await
        .expect("payjoin-cli receiver should output a bitcoin URI");
        tracing::debug!("Got bip21 {}", &bip21);

        terminate(cli_receiver).await.expect("Failed to kill payjoin-cli");
        bip21
    }

    /// Helper function to extract the first session id from history stdout
    async fn get_session_id_from_role(mut cli_role: tokio::process::Child) -> String {
        let mut stdout = cli_role.stdout.take().expect("failed to take stdout of child process");
        // Session-scoped lines are prefixed with `[<Role> <session id>]`.
        let session_id =
            wait_for_stdout_match(&mut stdout, |line| line.contains("Session established"))
                .await
                .expect("payjoin-cli should output a SessionId on session startup")
                .split_whitespace()
                .nth(1)
                .expect("could not split stdout")
                .trim_end_matches(']')
                .to_string();

        terminate(cli_role).await.expect("Failed to kill payjoin-cli");
        session_id
    }

    /// Read lines from `child_stdout` until `match_pattern` is found and the corresponding
    /// line is returned.
    /// Also writes every read line to tokio::io::stdout();
    async fn wait_for_stdout_match<F>(
        child_stdout: &mut tokio::process::ChildStdout,
        match_pattern: F,
    ) -> Option<String>
    where
        F: Fn(&str) -> bool,
    {
        let reader = BufReader::new(child_stdout);
        let mut lines = reader.lines();
        let mut res = None;

        let mut stdout = tokio::io::stdout();
        while let Some(line) = lines.next_line().await.expect("Failed to read line from stdout") {
            // Write all output to tests stdout
            stdout
                .write_all(format!("{line}\n").as_bytes())
                .await
                .expect("Failed to write to stdout");

            if match_pattern(&line) {
                res = Some(line);
                break;
            }
        }

        res
    }

    /// Read all lines from `child_stdout` until EOF and return them joined by newlines.
    /// Also writes every read line to tokio::io::stdout();
    async fn read_all_stdout(child_stdout: &mut tokio::process::ChildStdout) -> String {
        let reader = BufReader::new(child_stdout);
        let mut lines = reader.lines();
        let mut out = String::new();

        let mut stdout = tokio::io::stdout();
        while let Some(line) = lines.next_line().await.expect("Failed to read line from stdout") {
            stdout
                .write_all(format!("{line}\n").as_bytes())
                .await
                .expect("Failed to write to stdout");
            out.push_str(&line);
            out.push('\n');
        }

        out
    }

    /// Run the sender until it has posted the Original PSBT and polled once.
    ///
    /// Returns whether it fetched the receiver's post-quantum keys first.
    async fn send_until_request_timeout(mut cli_sender: Child) -> Result<bool, BoxError> {
        let mut stdout = cli_sender.stdout.take().expect("failed to take stdout of child process");
        let fetched_pq_keys = std::sync::atomic::AtomicBool::new(false);
        let timeout = tokio::time::Duration::from_secs(35);
        let res = tokio::time::timeout(
            timeout,
            wait_for_stdout_match(&mut stdout, |line| {
                if line.contains("Fetched the receiver's post-quantum keys.") {
                    fetched_pq_keys.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                line.contains("No response yet.")
            }),
        )
        .await?;

        terminate(cli_sender).await.expect("Failed to kill payjoin-cli initial sender");
        assert!(res.is_some(), "Fallback send was not detected");
        Ok(fetched_pq_keys.into_inner())
    }

    #[cfg(feature = "v1")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn send_receive_payjoin_v1() -> Result<(), BoxError> {
        use payjoin_test_utils::local_cert_key;

        let (bitcoind, _sender, _receiver) = init_bitcoind_sender_receiver(None, None)?;
        let temp_dir = tempdir()?;
        let receiver_db_path = temp_dir.path().join("receiver_db");
        let sender_db_path = temp_dir.path().join("sender_db");

        let payjoin_sent = tokio::spawn(async move {
            let receiver_rpchost = format!("http://{}/wallet/receiver", bitcoind.params.rpc_socket);
            let sender_rpchost = format!("http://{}/wallet/sender", bitcoind.params.rpc_socket);
            let cookie_file = &bitcoind.params.cookie_file;
            let pj_endpoint = "https://localhost";
            let payjoin_cli = env!("CARGO_BIN_EXE_payjoin-cli");

            let cert = local_cert_key();
            let cert_path = &temp_dir.path().join("localhost.crt");
            tokio::fs::write(cert_path, cert.cert.der().to_vec())
                .await
                .expect("must be able to write self signed certificate");

            let key_path = &temp_dir.path().join("localhost.key");
            tokio::fs::write(key_path, cert.signing_key.serialize_der())
                .await
                .expect("must be able to write self signed certificate");

            let mut cli_receiver = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--certificate-key")
                .arg(key_path)
                .arg("--bip78")
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("receive")
                .arg(RECEIVE_SATS)
                .arg("--port")
                .arg("0")
                .arg("--pj-endpoint")
                .arg(pj_endpoint)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");

            let stdout =
                cli_receiver.stdout.take().expect("Failed to take stdout of child process");
            let reader = BufReader::new(stdout);
            let mut stdout = tokio::io::stdout();
            let mut bip21 = String::new();

            let mut lines = reader.lines();

            while let Some(line) = lines.next_line().await.expect("Failed to read line from stdout")
            {
                // Write to stdout regardless
                stdout
                    .write_all(format!("{line}\n").as_bytes())
                    .await
                    .expect("Failed to write to stdout");

                if line.to_ascii_uppercase().starts_with("BITCOIN") {
                    bip21 = line;
                    break;
                }
            }
            tracing::debug!("Got bip21 {}", &bip21);

            let mut cli_sender = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--bip78")
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("send")
                .arg(&bip21)
                .arg("--fee-rate")
                .arg("1")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");

            let stdout = cli_sender.stdout.take().expect("Failed to take stdout of child process");
            let reader = BufReader::new(stdout);
            let (tx, mut rx) = tokio::sync::mpsc::channel(1);

            let mut lines = reader.lines();
            tokio::spawn(async move {
                let mut stdout = tokio::io::stdout();
                while let Some(line) =
                    lines.next_line().await.expect("Failed to read line from stdout")
                {
                    stdout
                        .write_all(format!("{line}\n").as_bytes())
                        .await
                        .expect("Failed to write to stdout");
                    if line.contains("Payjoin sent") {
                        let _ = tx.send(true).await;
                        break;
                    }
                }
            });

            let timeout = tokio::time::Duration::from_secs(10);
            let payjoin_sent = tokio::time::timeout(timeout, rx.recv())
                .await
                .unwrap_or(Some(false)) // timed out
                .expect("rx channel closed prematurely"); // recv() returned None

            terminate(cli_receiver).await.expect("Failed to kill payjoin-cli");
            terminate(cli_sender).await.expect("Failed to kill payjoin-cli");

            payjoin_sent
        })
        .await?;

        assert!(payjoin_sent, "Payjoin send was not detected");

        Ok(())
    }

    #[cfg(feature = "v2")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn send_receive_payjoin_v2() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use payjoin_test_utils::{init_tracing, TestServices};
        use tempfile::TempDir;

        type Result<T> = std::result::Result<T, BoxError>;

        init_tracing();
        let mut services = TestServices::initialize_with_relays(3).await?;
        let temp_dir = tempdir()?;

        let result = tokio::select! {
            res = services.take_ohttp_relay_handle() => Err(format!("Ohttp relay is long running: {res:?}").into()),
            res = services.take_directory_handle() => Err(format!("Directory server is long running: {res:?}").into()),
            res = send_receive_cli_async(&services, &temp_dir) => res,
        };

        assert!(result.is_ok(), "send_receive failed: {:#?}", result.unwrap_err());

        async fn send_receive_cli_async(services: &TestServices, temp_dir: &TempDir) -> Result<()> {
            let receiver_db_path = temp_dir.path().join("receiver_db");
            let sender_db_path = temp_dir.path().join("sender_db");
            let (bitcoind, _sender, _receiver) = init_bitcoind_sender_receiver(None, None)?;
            let cert_path = &temp_dir.path().join("localhost.der");
            tokio::fs::write(cert_path, services.cert()).await?;
            services.wait_for_services_ready().await?;
            let ohttp_keys = services.fetch_ohttp_keys().await?;
            let ohttp_keys_path = temp_dir.path().join("ohttp_keys");
            tokio::fs::write(&ohttp_keys_path, ohttp_keys.encode()?).await?;

            let receiver_rpchost = format!("http://{}/wallet/receiver", bitcoind.params.rpc_socket);
            let sender_rpchost = format!("http://{}/wallet/sender", bitcoind.params.rpc_socket);
            let cookie_file = &bitcoind.params.cookie_file;

            let payjoin_cli = env!("CARGO_BIN_EXE_payjoin-cli");

            let directory = &services.directory_url();
            let ohttp_relays = &services.ohttp_relay_urls();

            let cli_receive_initiator = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("receive")
                .arg(RECEIVE_SATS)
                .arg("--pj-directories")
                .arg(directory)
                .arg("--ohttp-keys")
                .arg(&ohttp_keys_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");
            let bip21 = get_bip21_from_receiver(cli_receive_initiator).await;
            assert!(bip21.contains("-PQ1"), "URI should offer the post-quantum layer: {bip21}");
            let cli_send_initiator = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("send")
                .arg(&bip21)
                .arg("--fee-rate")
                .arg("1")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");
            let fetched_pq_keys = send_until_request_timeout(cli_send_initiator).await?;
            assert!(fetched_pq_keys, "sender should fetch the receiver's post-quantum keys");

            let cli_receive_resumer = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("resume")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");
            respond_with_payjoin(cli_receive_resumer).await?;

            let cli_receive_resumer = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("resume")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");
            check_resume_not_completed(cli_receive_resumer).await?;

            let cli_send_resumer = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("send")
                .arg(&bip21)
                .arg("--fee-rate")
                .arg("1")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");
            check_payjoin_sent(cli_send_resumer).await?;

            // Need to mine a block
            let funding_address = bitcoind
                .client
                .get_new_address(None, None)?
                .address()
                .expect("address should be valid")
                .assume_checked();
            bitcoind.client.generate_to_address(1, &funding_address)?;

            // Resume the receiver to ensure we monitor for the payjoin proposal
            let cli_receive_resumer = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("resume")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");

            check_resume_completed(cli_receive_resumer).await?;
            // Check that neither the sender or the receiver have sessions to resume
            let cli_receive_resumer = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("resume")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");
            check_resume_has_no_sessions(cli_receive_resumer).await?;
            let cli_send_resumer = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("resume")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");
            check_resume_has_no_sessions(cli_send_resumer).await?;

            // The sender's requests went through the relays, so they are listed
            let relay_stats = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("relay-stats")
                .stderr(Stdio::inherit())
                .output()
                .await?;
            assert!(relay_stats.status.success(), "relay-stats failed");
            let relay_stats = String::from_utf8(relay_stats.stdout)?;
            assert!(relay_stats.starts_with("Relay"), "Missing header: {relay_stats}");
            assert!(
                ohttp_relays.split(',').any(|relay| relay_stats.contains(relay)),
                "No configured relay listed: {relay_stats}"
            );
            Ok(())
        }

        async fn respond_with_payjoin(mut cli_receive_resumer: Child) -> Result<()> {
            let mut stdout =
                cli_receive_resumer.stdout.take().expect("Failed to take stdout of child process");
            let timeout = tokio::time::Duration::from_secs(10);
            let res = tokio::time::timeout(
                timeout,
                wait_for_stdout_match(&mut stdout, |line| line.contains("Response successful")),
            )
            .await?;

            terminate(cli_receive_resumer).await.expect("Failed to kill payjoin-cli");
            assert!(res.is_some(), "Did not respond with Payjoin PSBT");
            Ok(())
        }

        async fn check_payjoin_sent(mut cli_send_resumer: Child) -> Result<()> {
            let mut stdout =
                cli_send_resumer.stdout.take().expect("Failed to take stdout of child process");
            let timeout = tokio::time::Duration::from_secs(10);
            let res = tokio::time::timeout(
                timeout,
                wait_for_stdout_match(&mut stdout, |line| line.contains("Payjoin sent")),
            )
            .await?;

            terminate(cli_send_resumer).await.expect("Failed to kill payjoin-cli");
            assert!(res.is_some(), "Payjoin send was not detected");
            Ok(())
        }

        async fn check_resume_has_no_sessions(mut cli_resumer: Child) -> Result<()> {
            let mut stdout =
                cli_resumer.stdout.take().expect("Failed to take stdout of child process");
            let timeout = tokio::time::Duration::from_secs(10);
            let res = tokio::time::timeout(
                timeout,
                wait_for_stdout_match(&mut stdout, |line| line.contains("No sessions to resume.")),
            )
            .await?;

            terminate(cli_resumer).await.expect("Failed to kill payjoin-cli");
            assert!(res.is_some(), "Expected no sessions to resume");
            Ok(())
        }

        async fn check_resume_completed(mut cli_resumer: Child) -> Result<()> {
            let mut stdout =
                cli_resumer.stdout.take().expect("Failed to take stdout of child process");
            let timeout = tokio::time::Duration::from_secs(10);
            let res = tokio::time::timeout(
                timeout,
                wait_for_stdout_match(&mut stdout, |line| line.ends_with("Session completed.")),
            )
            .await?;

            terminate(cli_resumer).await.expect("Failed to kill payjoin-cli");
            assert!(res.is_some(), "Expected all resumed sessions completed");
            Ok(())
        }

        async fn check_resume_not_completed(mut cli_resumer: Child) -> Result<()> {
            let mut stdout =
                cli_resumer.stdout.take().expect("Failed to take stdout of child process");
            let timeout = tokio::time::Duration::from_secs(10);
            let res = tokio::time::timeout(
                timeout,
                wait_for_stdout_match(&mut stdout, |line| line.ends_with("Session completed.")),
            )
            .await?;
            terminate(cli_resumer).await.expect("Failed to kill payjoin-cli");
            assert!(res.is_none(), "Expected resumed sessions not yet completed");
            Ok(())
        }
        Ok(())
    }

    /// A receiver with no spendable inputs can fund its wallet and resume the
    /// same session to complete the Payjoin.
    #[cfg(feature = "v2")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn receiver_reports_input_contribution_recovery_v2(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use payjoin_test_utils::{init_tracing, TestServices};
        use tempfile::TempDir;

        type Result<T> = std::result::Result<T, BoxError>;

        /// How long to wait for a payjoin-cli subprocess to print an expected line.
        const STDOUT_TIMEOUT: tokio::time::Duration = tokio::time::Duration::from_secs(10);

        init_tracing();
        let mut services = TestServices::initialize_with_relays(3).await?;
        let temp_dir = tempdir()?;

        let result = tokio::select! {
            res = services.take_ohttp_relay_handle() => Err(format!("Ohttp relay is long running: {res:?}").into()),
            res = services.take_directory_handle() => Err(format!("Directory server is long running: {res:?}").into()),
            res = recovery_cli_async(&services, &temp_dir) => res,
        };

        assert!(result.is_ok(), "receiver recovery test failed: {:#?}", result.unwrap_err());

        /// Read lines until the receiver reports how to recover.
        async fn wait_for_recovery_guidance(mut cli_receive_resumer: Child) -> Result<()> {
            let mut stdout =
                cli_receive_resumer.stdout.take().expect("Failed to take stdout of child process");
            let res = tokio::time::timeout(
                STDOUT_TIMEOUT,
                wait_for_stdout_match(&mut stdout, |line| {
                    line.contains("No spendable UTXOs available in wallet")
                        && line.contains("Please fund your wallet before resuming this session")
                        && line.contains("payjoin-cli cancel")
                        && line.contains("broadcast the original transaction")
                }),
            )
            .await?;

            terminate(cli_receive_resumer).await.expect("Failed to kill payjoin-cli");
            res.ok_or_else(|| "receiver did not report input contribution recovery options".into())
                .map(|_| ())
        }

        async fn wait_for_output(mut child: Child, expected: &str) -> Result<()> {
            let mut stdout = child.stdout.take().expect("Failed to take child stdout");
            let res = tokio::time::timeout(
                STDOUT_TIMEOUT,
                wait_for_stdout_match(&mut stdout, |line| line.contains(expected)),
            )
            .await?;

            terminate(child).await.expect("Failed to kill payjoin-cli");
            res.ok_or_else(|| format!("payjoin-cli did not report {expected:?}").into()).map(|_| ())
        }

        async fn recovery_cli_async(services: &TestServices, temp_dir: &TempDir) -> Result<()> {
            let receiver_db_path = temp_dir.path().join("receiver_db");
            let sender_db_path = temp_dir.path().join("sender_db");
            let (bitcoind, sender, receiver) = init_bitcoind_sender_receiver(None, None)?;

            // Empty the receiver wallet so it has no inputs to contribute.
            let sweep_address = sender.new_address()?;
            receiver.send_all(std::slice::from_ref(&sweep_address))?;
            bitcoind.client.generate_to_address(1, &sweep_address)?;

            let cert_path = &temp_dir.path().join("localhost.der");
            tokio::fs::write(cert_path, services.cert()).await?;
            services.wait_for_services_ready().await?;
            let ohttp_keys = services.fetch_ohttp_keys().await?;
            let ohttp_keys_path = temp_dir.path().join("ohttp_keys");
            tokio::fs::write(&ohttp_keys_path, ohttp_keys.encode()?).await?;

            let receiver_rpchost = format!("http://{}/wallet/receiver", bitcoind.params.rpc_socket);
            let sender_rpchost = format!("http://{}/wallet/sender", bitcoind.params.rpc_socket);
            let cookie_file = &bitcoind.params.cookie_file;
            let payjoin_cli = env!("CARGO_BIN_EXE_payjoin-cli");
            let directory = &services.directory_url();
            let ohttp_relays = &services.ohttp_relay_urls();

            // Receiver publishes a BIP21 and then goes offline.
            let cli_receive_initiator = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("receive")
                .arg(RECEIVE_SATS)
                .arg("--pj-directories")
                .arg(directory)
                .arg("--ohttp-keys")
                .arg(&ohttp_keys_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");
            let bip21 = get_bip21_from_receiver(cli_receive_initiator).await;

            // Sender posts the original proposal and waits for a response.
            let cli_send_initiator = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("send")
                .arg(&bip21)
                .arg("--fee-rate")
                .arg("1")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");
            send_until_request_timeout(cli_send_initiator).await?;

            // Receiver resumes and reports both recovery options without
            // automatically cancelling the session.
            let cli_receive_resumer = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("resume")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli");
            wait_for_recovery_guidance(cli_receive_resumer).await?;

            // Fund the receiver, then resume the unchanged WantsInputs state.
            let funding_address = receiver.new_address()?;
            sender.send_to_address(&funding_address, Amount::from_sat(100_000))?;
            bitcoind.client.generate_to_address(1, &sweep_address)?;

            let cli_receive_resumer = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("resume")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to resume payjoin-cli receiver");
            wait_for_output(cli_receive_resumer, "Response successful").await?;

            // The sender receives and broadcasts the Payjoin proposal.
            let cli_send_resumer = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("send")
                .arg(&bip21)
                .arg("--fee-rate")
                .arg("1")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to resume payjoin-cli sender");
            wait_for_output(cli_send_resumer, "Payjoin sent").await?;

            bitcoind.client.generate_to_address(1, &sweep_address)?;

            // Monitoring the same receiver session observes the confirmed
            // Payjoin and closes the session successfully.
            let cli_receive_resumer = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("resume")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to resume payjoin-cli receiver monitoring");
            wait_for_output(cli_receive_resumer, "Session completed.").await?;
            Ok(())
        }
        Ok(())
    }

    /// A receiver session the sender settles with its fallback before the
    /// receiver posts a proposal closes on `resume` once the fallback confirms.
    #[cfg(feature = "v2")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn receiver_settles_fallback_before_proposal_v2(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use std::cell::Cell;

        use payjoin_test_utils::{init_tracing, TestServices};
        use tempfile::TempDir;

        type Result<T> = std::result::Result<T, BoxError>;

        /// How long to wait for a payjoin-cli subprocess to print an expected line.
        const STDOUT_TIMEOUT: tokio::time::Duration = tokio::time::Duration::from_secs(10);

        init_tracing();
        let mut services = TestServices::initialize_with_relays(3).await?;
        let temp_dir = tempdir()?;

        let result = tokio::select! {
            res = services.take_ohttp_relay_handle() => Err(format!("Ohttp relay is long running: {res:?}").into()),
            res = services.take_directory_handle() => Err(format!("Directory server is long running: {res:?}").into()),
            res = settle_fallback_cli_async(&services, &temp_dir) => res,
        };

        assert!(
            result.is_ok(),
            "receiver fallback settlement test failed: {:#?}",
            result.unwrap_err()
        );

        /// Wait for `child` to print lines containing each of `expected`, in
        /// order, then terminate it.
        async fn wait_for_lines(mut child: Child, expected: &[&str]) -> Result<()> {
            let mut stdout = child.stdout.take().expect("Failed to take child stdout");
            let next = Cell::new(0);
            let res = tokio::time::timeout(
                STDOUT_TIMEOUT,
                wait_for_stdout_match(&mut stdout, |line| {
                    while next.get() < expected.len() && line.contains(expected[next.get()]) {
                        next.set(next.get() + 1);
                    }
                    next.get() == expected.len()
                }),
            )
            .await;

            terminate(child).await.expect("Failed to kill payjoin-cli");
            match res {
                Ok(Some(_)) => Ok(()),
                _ => Err(format!("payjoin-cli did not report {:?}", expected[next.get()]).into()),
            }
        }

        async fn settle_fallback_cli_async(
            services: &TestServices,
            temp_dir: &TempDir,
        ) -> Result<()> {
            let receiver_db_path = temp_dir.path().join("receiver_db");
            let sender_db_path = temp_dir.path().join("sender_db");
            let (bitcoind, sender, receiver) = init_bitcoind_sender_receiver(None, None)?;

            // Empty the receiver wallet so its session stops at input
            // contribution, before a proposal exists.
            let sweep_address = sender.new_address()?;
            receiver.send_all(std::slice::from_ref(&sweep_address))?;
            bitcoind.client.generate_to_address(1, &sweep_address)?;

            let cert_path = &temp_dir.path().join("localhost.der");
            tokio::fs::write(cert_path, services.cert()).await?;
            services.wait_for_services_ready().await?;
            let ohttp_keys = services.fetch_ohttp_keys().await?;
            let ohttp_keys_path = temp_dir.path().join("ohttp_keys");
            tokio::fs::write(&ohttp_keys_path, ohttp_keys.encode()?).await?;

            let receiver_rpchost = format!("http://{}/wallet/receiver", bitcoind.params.rpc_socket);
            let sender_rpchost = format!("http://{}/wallet/sender", bitcoind.params.rpc_socket);
            let cookie_file = &bitcoind.params.cookie_file;
            let payjoin_cli = env!("CARGO_BIN_EXE_payjoin-cli");
            let directory = &services.directory_url();
            let ohttp_relays = &services.ohttp_relay_urls();
            let cli = |rpchost: &str, db_path: &std::path::Path| {
                let mut cmd = Command::new(payjoin_cli);
                cmd.arg("--root-certificate")
                    .arg(cert_path)
                    .arg("--rpchost")
                    .arg(rpchost)
                    .arg("--cookie-file")
                    .arg(cookie_file)
                    .arg("--db-path")
                    .arg(db_path)
                    .arg("--ohttp-relays")
                    .arg(ohttp_relays)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::inherit());
                cmd
            };
            let resume_receiver = || {
                cli(&receiver_rpchost, &receiver_db_path)
                    .arg("resume")
                    .spawn()
                    .expect("Failed to execute payjoin-cli")
            };

            // Receiver publishes a BIP21 and then goes offline.
            let cli_receive_initiator = cli(&receiver_rpchost, &receiver_db_path)
                .arg("receive")
                .arg(RECEIVE_SATS)
                .arg("--pj-directories")
                .arg(directory)
                .arg("--ohttp-keys")
                .arg(&ohttp_keys_path)
                .spawn()
                .expect("Failed to execute payjoin-cli");
            let bip21 = get_bip21_from_receiver(cli_receive_initiator).await;

            // Sender posts the original proposal and waits for a response.
            let mut cli_send_initiator = cli(&sender_rpchost, &sender_db_path)
                .arg("send")
                .arg(&bip21)
                .arg("--fee-rate")
                .arg("1")
                .spawn()
                .expect("Failed to execute payjoin-cli");
            let mut stdout = cli_send_initiator.stdout.take().expect("Failed to take child stdout");
            let posted_line = tokio::time::timeout(
                tokio::time::Duration::from_secs(35),
                wait_for_stdout_match(&mut stdout, |line| line.contains("No response yet.")),
            )
            .await?;
            terminate(cli_send_initiator).await.expect("Failed to kill payjoin-cli");
            // Session-scoped lines are prefixed with `[<Role> <session id>]`.
            let sender_session_id = posted_line
                .expect("sender should post the original proposal")
                .split_whitespace()
                .nth(1)
                .expect("could not split stdout")
                .trim_end_matches(']')
                .to_string();

            // Receiver retrieves the original and stops for lack of inputs.
            wait_for_lines(resume_receiver(), &["No spendable UTXOs available in wallet"]).await?;

            // Sender gives up and broadcasts the fallback.
            let cli_cancel = cli(&sender_rpchost, &sender_db_path)
                .arg("cancel")
                .arg(&sender_session_id)
                .spawn()
                .expect("Failed to execute payjoin-cli cancel");
            wait_for_lines(cli_cancel, &["Broadcasted fallback transaction txid"]).await?;

            // An unconfirmed fallback leaves the session open.
            wait_for_lines(
                resume_receiver(),
                &["Fallback transaction", "has 0 of 1 confirmation(s)"],
            )
            .await?;

            // Once the fallback confirms, resume closes the session.
            bitcoind.client.generate_to_address(1, &sweep_address)?;
            wait_for_lines(
                resume_receiver(),
                &["resolved the session with 1 confirmation(s)", "Session completed."],
            )
            .await?;
            wait_for_lines(resume_receiver(), &["No sessions to resume."]).await?;
            Ok(())
        }
        Ok(())
    }

    #[cfg(all(feature = "v1", feature = "v2", feature = "_manual-tls"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn send_receive_payjoin_v2_to_v1() -> Result<(), Box<dyn std::error::Error + Send + Sync>>
    {
        use payjoin_test_utils::{init_tracing, local_cert_key, TestServices};
        use tempfile::TempDir;

        type Result<T> = std::result::Result<T, BoxError>;

        init_tracing();
        let services = TestServices::initialize_with_relays(3).await?;
        let temp_dir = tempdir()?;

        let result = send_v2_receive_v1_async(&services, &temp_dir).await;
        assert!(result.is_ok(), "v2-to-v1 test failed: {:#?}", result.unwrap_err());

        async fn send_v2_receive_v1_async(
            services: &TestServices,
            temp_dir: &TempDir,
        ) -> Result<()> {
            let receiver_db_path = temp_dir.path().join("receiver_db");
            let sender_db_path = temp_dir.path().join("sender_db");
            let (bitcoind, _sender, _receiver) = init_bitcoind_sender_receiver(None, None)?;

            // Set up certificates for v1 receiver (needs local HTTPS server)
            let cert = local_cert_key();
            let cert_path = &temp_dir.path().join("localhost.crt");
            tokio::fs::write(cert_path, cert.cert.der().to_vec())
                .await
                .expect("must be able to write self signed certificate");

            let key_path = &temp_dir.path().join("localhost.key");
            tokio::fs::write(key_path, cert.signing_key.serialize_der())
                .await
                .expect("must be able to write self signed certificate");

            // Set up v2 services certificates for v2 sender (even though it will fall back to v1)
            let v2_cert_path = &temp_dir.path().join("localhost.der");
            tokio::fs::write(v2_cert_path, services.cert()).await?;
            services.wait_for_services_ready().await?;

            let receiver_rpchost = format!("http://{}/wallet/receiver", bitcoind.params.rpc_socket);
            let sender_rpchost = format!("http://{}/wallet/sender", bitcoind.params.rpc_socket);
            let cookie_file = &bitcoind.params.cookie_file;

            let payjoin_cli = env!("CARGO_BIN_EXE_payjoin-cli");
            let pj_endpoint = "https://localhost";

            // Start v1 receiver with --bip78 flag and keep it running
            let mut cli_receive_v1 = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--certificate-key")
                .arg(key_path)
                .arg("--bip78") // Force BIP78 (v1) mode
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("receive")
                .arg(RECEIVE_SATS)
                .arg("--port")
                .arg("0")
                .arg("--pj-endpoint")
                .arg(pj_endpoint)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli v1 receiver");

            // Extract BIP21 from receiver stdout without terminating the receiver
            let stdout =
                cli_receive_v1.stdout.take().expect("Failed to take stdout of child process");
            let reader = BufReader::new(stdout);
            let mut stdout_writer = tokio::io::stdout();
            let mut bip21 = String::new();
            let mut lines = reader.lines();

            while let Some(line) = lines.next_line().await.expect("Failed to read line from stdout")
            {
                // Write to stdout regardless
                stdout_writer
                    .write_all(format!("{line}\n").as_bytes())
                    .await
                    .expect("Failed to write to stdout");

                if line.to_ascii_uppercase().starts_with("BITCOIN") {
                    bip21 = line;
                    break;
                }
            }
            tracing::debug!("Got v1 bip21 from receiver: {}", &bip21);

            // Start v2 sender (default behavior without --bip78)
            // This will detect the v1 URI and automatically use v1 protocol
            let mut cli_send_v2 = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path) // Use same cert since v2 sender will fallback to v1 protocol
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("--ohttp-relays")
                .arg(services.ohttp_relay_urls())
                .arg("send")
                .arg(&bip21)
                .arg("--fee-rate")
                .arg("1")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli v2 sender");

            // Check that v2 sender successfully completes the v1 payjoin
            let sender_stdout =
                cli_send_v2.stdout.take().expect("Failed to take stdout of child process");
            let sender_reader = BufReader::new(sender_stdout);
            let (tx, mut rx) = tokio::sync::mpsc::channel(1);

            let mut sender_lines = sender_reader.lines();
            tokio::spawn(async move {
                let mut stdout = tokio::io::stdout();
                while let Some(line) =
                    sender_lines.next_line().await.expect("Failed to read line from stdout")
                {
                    stdout
                        .write_all(format!("{line}\n").as_bytes())
                        .await
                        .expect("Failed to write to stdout");
                    if line.contains("Payjoin sent") {
                        let _ = tx.send(true).await;
                        break;
                    }
                }
            });

            let timeout = tokio::time::Duration::from_secs(30);
            let payjoin_sent = tokio::time::timeout(timeout, rx.recv())
                .await
                .unwrap_or(Some(false)) // timed out
                .expect("rx channel closed prematurely"); // recv() returned None

            // Clean up both processes
            terminate(cli_receive_v1).await.expect("Failed to kill payjoin-cli v1 receiver");
            terminate(cli_send_v2).await.expect("Failed to kill payjoin-cli v2 sender");

            assert!(payjoin_sent, "Expected payjoin completion or fallback transaction");

            Ok(())
        }

        Ok(())
    }

    /// A v2 sender paying a v1 receiver refuses a response that declares more
    /// than the limit without waiting for it, and says how to broadcast the
    /// fallback transaction.
    #[cfg(all(feature = "v1", feature = "v2"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sender_refuses_oversized_v1_response_v2() -> Result<(), BoxError> {
        use std::sync::Arc;
        use std::time::Duration;

        use payjoin_test_utils::local_cert_key;
        use tokio::io::AsyncReadExt;
        use tokio_rustls::rustls::crypto::aws_lc_rs;
        use tokio_rustls::rustls::pki_types::PrivateKeyDer;
        use tokio_rustls::rustls::ServerConfig;
        use tokio_rustls::TlsAcceptor;

        let (bitcoind, _sender, receiver) = init_bitcoind_sender_receiver(None, None)?;
        let temp_dir = tempdir()?;

        let cert = local_cert_key();
        let cert_path = temp_dir.path().join("localhost.crt");
        tokio::fs::write(&cert_path, cert.cert.der()).await?;
        let key = PrivateKeyDer::try_from(cert.signing_key.serialize_der())?;
        let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept should succeed");
            let mut stream = acceptor.accept(stream).await.expect("TLS handshake should succeed");
            let _ = stream.read(&mut [0; 4096]).await;
            let len = payjoin::MAX_CONTENT_LENGTH + 1;
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n");
            stream.write_all(head.as_bytes()).await.expect("write should succeed");
            stream.flush().await.expect("flush should succeed");
            // Hold the connection open without sending the body.
            std::future::pending::<()>().await;
        });

        let address = receiver.new_address()?;
        let bip21 = format!("bitcoin:{address}?amount=0.00054321&pj=https://localhost:{port}/");
        let mut cli_sender = Command::new(env!("CARGO_BIN_EXE_payjoin-cli"))
            .arg("--root-certificate")
            .arg(&cert_path)
            .arg("--rpchost")
            .arg(format!("http://{}/wallet/sender", bitcoind.params.rpc_socket))
            .arg("--cookie-file")
            .arg(&bitcoind.params.cookie_file)
            .arg("--db-path")
            .arg(temp_dir.path().join("sender_db"))
            // Required for v2, but never contacted when the receiver is v1.
            .arg("--ohttp-relays")
            .arg("https://localhost:1")
            .arg("send")
            .arg(&bip21)
            .arg("--fee-rate")
            .arg("1")
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()?;

        let mut stdout = cli_sender.stdout.take().expect("failed to take stdout of child process");
        let output = tokio::time::timeout(Duration::from_secs(30), read_all_stdout(&mut stdout))
            .await
            .expect("the sender should refuse the response without waiting for the body");
        assert!(!cli_sender.wait().await?.success(), "the send should fail");
        assert!(output.contains("sendrawtransaction"), "no fallback instructions: {output}");

        Ok(())
    }

    #[cfg(feature = "v2")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sender_cancel_v2() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use payjoin_test_utils::{init_tracing, TestServices};
        use tempfile::TempDir;

        type Result<T> = std::result::Result<T, BoxError>;

        init_tracing();
        let mut services = TestServices::initialize_with_relays(3).await?;
        let temp_dir = tempdir()?;

        let result = tokio::select! {
            res = services.take_ohttp_relay_handle() => Err(format!("Ohttp relay is long running: {res:?}").into()),
            res = services.take_directory_handle() => Err(format!("Directory server is long running: {res:?}").into()),
            res = cancel_cli_async(&services, &temp_dir) => res,
        };

        assert!(result.is_ok(), "sender_cancel_v2 failed: {:#?}", result.unwrap_err());

        async fn cancel_cli_async(services: &TestServices, temp_dir: &TempDir) -> Result<()> {
            let sender_db_path = temp_dir.path().join("sender_db");
            let (bitcoind, sender, _receiver) = init_bitcoind_sender_receiver(None, None)?;
            let cert_path = &temp_dir.path().join("localhost.der");
            tokio::fs::write(cert_path, services.cert()).await?;
            services.wait_for_services_ready().await?;
            let ohttp_keys = services.fetch_ohttp_keys().await?;
            let ohttp_keys_path = temp_dir.path().join("ohttp_keys");
            tokio::fs::write(&ohttp_keys_path, ohttp_keys.encode()?).await?;

            let receiver_db_path = temp_dir.path().join("receiver_db");
            let receiver_rpchost = format!("http://{}/wallet/receiver", bitcoind.params.rpc_socket);
            let sender_rpchost = format!("http://{}/wallet/sender", bitcoind.params.rpc_socket);
            let cookie_file = &bitcoind.params.cookie_file;
            let payjoin_cli = env!("CARGO_BIN_EXE_payjoin-cli");
            let directory = &services.directory_url();
            let ohttp_relays = &services.ohttp_relay_urls();

            // Get a BIP21 from a receiver then kill it so the sender can never complete payjoin
            let cli_receiver = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("receive")
                .arg(RECEIVE_SATS)
                .arg("--pj-directories")
                .arg(directory)
                .arg("--ohttp-keys")
                .arg(&ohttp_keys_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli receiver");
            let bip21 = get_bip21_from_receiver(cli_receiver).await;

            // Start sender and let it time out waiting for a response
            // We read its stdout to capture both the session ID and the timeout.
            let cli_sender = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("send")
                .arg(&bip21)
                .arg("--fee-rate")
                .arg("1")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli sender");

            let session_id = get_session_id_from_role(cli_sender).await;

            // Run `payjoin-cli cancel <session-id>`: cancels and broadcasts the fallback tx
            let mut cli_cancel = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("cancel")
                .arg(&session_id)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli cancel");

            let mut cancel_stdout =
                cli_cancel.stdout.take().expect("failed to take stdout of cancel");
            let timeout = tokio::time::Duration::from_secs(10);
            let broadcast_line = tokio::time::timeout(
                timeout,
                wait_for_stdout_match(&mut cancel_stdout, |l| {
                    l.contains("Broadcasted fallback transaction txid")
                }),
            )
            .await?;
            terminate(cli_cancel).await.expect("Failed to kill payjoin-cli cancel");
            let subcommand_output = broadcast_line.expect("cancel should broadcast fallback tx");
            let fallback_txid = subcommand_output.split_whitespace().last().unwrap_or("");
            let fallback_txid = Txid::from_str(fallback_txid).expect("valid txid");

            assert!(
                sender.get_raw_transaction(fallback_txid).is_ok(),
                "fallback tx should be in the mempool after cancel"
            );

            // Re-run `cancel` on the now-closed session: the command must still
            // recognize the session exists and report it is already closed.
            let mut cli_cancel_again = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("cancel")
                .arg(&session_id)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli cancel on closed session");

            let raw_tx = sender.get_transaction(fallback_txid)?.into_model()?.tx;
            let expected_hex = payjoin::bitcoin::consensus::encode::serialize_hex(&raw_tx);

            let mut cancel_again_stdout = cli_cancel_again
                .stdout
                .take()
                .expect("failed to take stdout of cancel on closed session");
            let cancel_again_output =
                tokio::time::timeout(timeout, read_all_stdout(&mut cancel_again_stdout)).await?;
            terminate(cli_cancel_again)
                .await
                .expect("Failed to kill payjoin-cli cancel on closed session");

            assert!(
                cancel_again_output.contains(&format!("[Sender   {session_id}] Session was already cancelled")),
                "cancel on closed session should reference the session id and report it is already closed; got: {cancel_again_output}"
            );
            assert!(
                cancel_again_output.contains(&expected_hex),
                "cancel on closed session should print the fallback transaction consensus hex; got: {cancel_again_output}"
            );

            Ok(())
        }

        Ok(())
    }

    #[cfg(feature = "v2")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn receiver_cancel_v2() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use payjoin_test_utils::{init_tracing, TestServices};
        use tempfile::TempDir;

        type Result<T> = std::result::Result<T, BoxError>;

        init_tracing();
        let mut services = TestServices::initialize_with_relays(3).await?;
        let temp_dir = tempdir()?;

        let result = tokio::select! {
            res = services.take_ohttp_relay_handle() => Err(format!("Ohttp relay is long running: {res:?}").into()),
            res = services.take_directory_handle() => Err(format!("Directory server is long running: {res:?}").into()),
            res = cancel_cli_async(&services, &temp_dir) => res,
        };

        assert!(result.is_ok(), "receiver_cancel_v2 failed: {:#?}", result.unwrap_err());

        async fn cancel_cli_async(services: &TestServices, temp_dir: &TempDir) -> Result<()> {
            let receiver_db_path = temp_dir.path().join("receiver_db");
            let (bitcoind, _sender, _receiver) = init_bitcoind_sender_receiver(None, None)?;
            let cert_path = &temp_dir.path().join("localhost.der");
            tokio::fs::write(cert_path, services.cert()).await?;
            services.wait_for_services_ready().await?;
            let ohttp_keys = services.fetch_ohttp_keys().await?;
            let ohttp_keys_path = temp_dir.path().join("ohttp_keys");
            tokio::fs::write(&ohttp_keys_path, ohttp_keys.encode()?).await?;

            let receiver_rpchost = format!("http://{}/wallet/receiver", bitcoind.params.rpc_socket);
            let cookie_file = &bitcoind.params.cookie_file;
            let payjoin_cli = env!("CARGO_BIN_EXE_payjoin-cli");
            let directory = &services.directory_url();
            let ohttp_relays = &services.ohttp_relay_urls();

            // Start a receiver and capture its BIP21 so a session is persisted,
            // then leave it parked at Initialized waiting for a proposal.
            let cli_receiver = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("receive")
                .arg(RECEIVE_SATS)
                .arg("--pj-directories")
                .arg(directory)
                .arg("--ohttp-keys")
                .arg(&ohttp_keys_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli receiver");

            let session_id = get_session_id_from_role(cli_receiver).await;

            // Run `payjoin-cli cancel <session-id> --role receiver`: the session is at
            // Initialized so there is no fallback transaction to broadcast.
            let mut cli_cancel = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("cancel")
                .arg(&session_id)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli cancel");

            let mut cancel_stdout =
                cli_cancel.stdout.take().expect("failed to take stdout of cancel");
            let timeout = tokio::time::Duration::from_secs(10);
            let cancel_line = tokio::time::timeout(
                timeout,
                wait_for_stdout_match(&mut cancel_stdout, |l| {
                    l.contains("No fallback transaction to broadcast")
                }),
            )
            .await?;
            terminate(cli_cancel).await.expect("Failed to kill payjoin-cli cancel");
            let subcommand_output =
                cancel_line.expect("cancel should report no fallback transaction");

            assert!(
                subcommand_output.contains(&format!("[Receiver {session_id}] Session cancelled")),
                "cancel should reference the cancelled session id"
            );

            // Re-run `cancel` on the now-closed session: the command must still
            // recognize the session exists and report it is already closed.
            let mut cli_cancel_again = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("cancel")
                .arg(&session_id)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli cancel on closed session");

            let mut cancel_again_stdout = cli_cancel_again
                .stdout
                .take()
                .expect("failed to take stdout of cancel on closed session");
            let cancel_again_line = tokio::time::timeout(
                timeout,
                wait_for_stdout_match(&mut cancel_again_stdout, |l| {
                    l.contains("is already closed")
                }),
            )
            .await?;
            terminate(cli_cancel_again)
                .await
                .expect("Failed to kill payjoin-cli cancel on closed session");
            let cancel_again_output = cancel_again_line
                .expect("cancel on closed session should report it is already closed");

            assert!(
                cancel_again_output.contains(&format!("[Receiver {session_id}] Session is already closed")),
                "cancel on closed session should reference the session id and report it is already closed"
            );

            Ok(())
        }

        Ok(())
    }

    #[cfg(feature = "v2")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sender_expire_v2() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use payjoin_test_utils::{init_tracing, TestServices};
        use tempfile::TempDir;

        type Result<T> = std::result::Result<T, BoxError>;

        init_tracing();
        let mut services = TestServices::initialize_with_relays(3).await?;
        let temp_dir = tempdir()?;

        let result = tokio::select! {
            res = services.take_ohttp_relay_handle() => Err(format!("Ohttp relay is long running: {res:?}").into()),
            res = services.take_directory_handle() => Err(format!("Directory server is long running: {res:?}").into()),
            res = expire_sender_async(&services, &temp_dir) => res,
        };

        assert!(result.is_ok(), "sender_expire_v2 failed: {:#?}", result.unwrap_err());

        async fn expire_sender_async(services: &TestServices, temp_dir: &TempDir) -> Result<()> {
            let sender_db_path = temp_dir.path().join("sender_db");
            let (bitcoind, _sender, _receiver) = init_bitcoind_sender_receiver(None, None)?;
            let cert_path = &temp_dir.path().join("localhost.der");
            tokio::fs::write(cert_path, services.cert()).await?;
            services.wait_for_services_ready().await?;
            let ohttp_keys = services.fetch_ohttp_keys().await?;
            let ohttp_keys_path = temp_dir.path().join("ohttp_keys");
            tokio::fs::write(&ohttp_keys_path, ohttp_keys.encode()?).await?;

            let receiver_db_path = temp_dir.path().join("receiver_db");
            let receiver_rpchost = format!("http://{}/wallet/receiver", bitcoind.params.rpc_socket);
            let sender_rpchost = format!("http://{}/wallet/sender", bitcoind.params.rpc_socket);
            let cookie_file = &bitcoind.params.cookie_file;
            let payjoin_cli = env!("CARGO_BIN_EXE_payjoin-cli");
            let directory = &services.directory_url();
            let ohttp_relays = &services.ohttp_relay_urls();

            // Start receiver with short 15s expiry, get BIP21, kill receiver
            let cli_receiver = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("receive")
                .arg(RECEIVE_SATS)
                .arg("--pj-directories")
                .arg(directory)
                .arg("--ohttp-keys")
                .arg(&ohttp_keys_path)
                .arg("--expire-in")
                .arg("5")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli receiver");
            let bip21 = get_bip21_from_receiver(cli_receiver).await;

            // Start sender with the BIP21 (15s expiry embedded from receiver)
            // Sender posts original proposal, polls until expiry, auto-cancels
            let mut cli_sender = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&sender_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&sender_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("send")
                .arg(&bip21)
                .arg("--fee-rate")
                .arg("1")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli sender");

            let mut sender_stdout =
                cli_sender.stdout.take().expect("failed to take stdout of sender");
            let timeout = tokio::time::Duration::from_secs(60);
            let expire_line = tokio::time::timeout(
                timeout,
                wait_for_stdout_match(&mut sender_stdout, |l| {
                    l.contains("Broadcast the original transaction manually")
                }),
            )
            .await?;

            // Process should exit on its own after handling expiry
            let _ = cli_sender.wait().await;

            assert!(expire_line.is_some(), "sender should print fallback tx hex on expiry");

            Ok(())
        }

        Ok(())
    }

    /// A directory with no key message for a URI that offers the
    /// post-quantum layer ends the sender's key fetch at once, since a
    /// receiver shares its URI only once the key message is stored. The
    /// sender then fails without a session.
    #[cfg(feature = "v2")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sender_fails_on_empty_pq_key_mailbox_v2() -> Result<(), BoxError> {
        use payjoin::bitcoin::{Address, Network, ScriptBuf};
        use payjoin::receive::v2::ReceiverBuilder;
        use payjoin_test_utils::{init_tracing, InMemoryPersister, TestServices};

        init_tracing();
        let services = TestServices::initialize().await.map_err(|e| -> BoxError { e })?;
        let temp_dir = tempdir()?;
        let (bitcoind, _sender, _receiver) = init_bitcoind_sender_receiver(None, None)?;
        let cert_path = temp_dir.path().join("localhost.der");
        tokio::fs::write(&cert_path, services.cert()).await?;
        services.wait_for_services_ready().await?;
        let ohttp_keys = services.fetch_ohttp_keys().await?;
        let db_path = temp_dir.path().join("sender_db");
        let payjoin_cli = env!("CARGO_BIN_EXE_payjoin-cli");

        // A classic session stores no key message, so adding the `PQ`
        // parameter to its URI offers keys the directory doesn't have.
        let address = Address::p2wsh(&ScriptBuf::new(), Network::Regtest);
        let receiver = ReceiverBuilder::new(address, services.directory_url(), ohttp_keys)?
            .with_amount(Amount::from_sat(RECEIVE_SATS.parse()?))
            .build()
            .save(&InMemoryPersister::default())?;
        let classic = receiver.pj_uri().to_string();
        let bip21 = classic.replacen("-RK1", "-PQ1-RK1", 1);
        assert_ne!(bip21, classic, "URI should have a receiver key parameter");

        let send = Command::new(payjoin_cli)
            .arg("--root-certificate")
            .arg(&cert_path)
            .arg("--rpchost")
            .arg(format!("http://{}/wallet/sender", bitcoind.params.rpc_socket))
            .arg("--cookie-file")
            .arg(&bitcoind.params.cookie_file)
            .arg("--db-path")
            .arg(&db_path)
            .arg("--ohttp-relays")
            .arg(services.ohttp_relay_urls())
            .arg("send")
            .arg(&bip21)
            .arg("--fee-rate")
            .arg("1")
            .kill_on_drop(true)
            .output();
        let output = tokio::time::timeout(tokio::time::Duration::from_secs(60), send).await??;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "{stdout}");
        assert!(
            stderr.contains(
                "The directory has no post-quantum key message for this URI. Nothing was sent."
            ),
            "{stderr}"
        );
        assert!(!stdout.contains("Session established"), "{stdout}");

        Ok(())
    }

    /// When every relay fails, the receiver stops without an error and tells
    /// the user to resume later, and the session resumes from where it was.
    #[cfg(feature = "v2")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn receiver_pauses_on_transient_error_v2(
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use payjoin_test_utils::{init_tracing, TestServices};
        use tempfile::TempDir;

        type Result<T> = std::result::Result<T, BoxError>;

        init_tracing();
        let mut services = TestServices::initialize_with_relays(2).await?;
        let temp_dir = tempdir()?;

        let result = tokio::select! {
            res = services.take_ohttp_relay_handle() => Err(format!("Ohttp relay is long running: {res:?}").into()),
            res = services.take_directory_handle() => Err(format!("Directory server is long running: {res:?}").into()),
            res = pause_receiver_async(&services, &temp_dir) => res,
        };

        assert!(
            result.is_ok(),
            "receiver_pauses_on_transient_error_v2 failed: {:#?}",
            result.unwrap_err()
        );

        async fn pause_receiver_async(services: &TestServices, temp_dir: &TempDir) -> Result<()> {
            let receiver_db_path = temp_dir.path().join("receiver_db");
            let (bitcoind, _sender, _receiver) = init_bitcoind_sender_receiver(None, None)?;
            let cert_path = &temp_dir.path().join("localhost.der");
            tokio::fs::write(cert_path, services.cert()).await?;
            services.wait_for_services_ready().await?;
            let ohttp_keys = services.fetch_ohttp_keys().await?;
            let ohttp_keys_path = temp_dir.path().join("ohttp_keys");
            tokio::fs::write(&ohttp_keys_path, ohttp_keys.encode()?).await?;

            let receiver_rpchost = format!("http://{}/wallet/receiver", bitcoind.params.rpc_socket);
            let cookie_file = &bitcoind.params.cookie_file;
            let payjoin_cli = env!("CARGO_BIN_EXE_payjoin-cli");
            let directory = &services.directory_url();
            // A relay that forwards to a working relay until the receiver
            // prints its URI, and then closes every connection, open or new,
            // so the receiver's poll fails. The receiver reads the
            // directory's key configuration list and stores its key message
            // through a relay before its session exists. Holding the listener
            // keeps another process from taking the port.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let relay = format!("http://{}", listener.local_addr()?);
            let upstream = services.ohttp_relay_url().trim_start_matches("http://").to_owned();
            let (relay_open, relay_open_rx) = tokio::sync::watch::channel(true);
            let relay_server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut open = relay_open_rx.clone();
                    if !*open.borrow() {
                        continue;
                    }
                    let upstream = upstream.clone();
                    tokio::spawn(async move {
                        let Ok(mut upstream) = tokio::net::TcpStream::connect(upstream).await
                        else {
                            return;
                        };
                        tokio::select! {
                            _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream) => {}
                            _ = open.wait_for(|open| !open) => {}
                        }
                    });
                }
            });

            let mut cli_receiver = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(&relay)
                .arg("receive")
                .arg(RECEIVE_SATS)
                .arg("--pj-directories")
                .arg(directory)
                .arg("--ohttp-keys")
                .arg(&ohttp_keys_path)
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli receiver");
            let receiver_stdout =
                cli_receiver.stdout.take().expect("failed to take stdout of receiver");
            let timeout = tokio::time::Duration::from_secs(60);
            let output = tokio::time::timeout(timeout, async {
                let mut lines = BufReader::new(receiver_stdout).lines();
                let mut out = String::new();
                while let Some(line) = lines.next_line().await? {
                    println!("{line}");
                    if line.to_ascii_uppercase().starts_with("BITCOIN") {
                        relay_open.send_replace(false);
                    }
                    out.push_str(&line);
                    out.push('\n');
                }
                Ok::<_, std::io::Error>(out)
            })
            .await??;
            let status = cli_receiver.wait().await?;
            relay_server.abort();

            assert!(status.success(), "a transient error should not fail the run: {status}");
            assert!(
                output.contains("Session paused") && output.contains("payjoin-cli resume"),
                "receiver should tell the user to resume later, got:\n{output}"
            );

            let mut cli_resumer = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(services.ohttp_relay_urls())
                .arg("resume")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli resume");
            let mut resumer_stdout =
                cli_resumer.stdout.take().expect("failed to take stdout of resumer");
            let polling = tokio::time::timeout(
                timeout,
                wait_for_stdout_match(&mut resumer_stdout, |l| {
                    l.contains("Polling receive request")
                }),
            )
            .await?;
            terminate(cli_resumer).await?;

            assert!(polling.is_some(), "the paused session should resume polling");
            Ok(())
        }

        Ok(())
    }

    #[cfg(feature = "v2")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn receiver_expire_v2() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use payjoin_test_utils::{init_tracing, TestServices};
        use tempfile::TempDir;

        type Result<T> = std::result::Result<T, BoxError>;

        init_tracing();
        let mut services = TestServices::initialize_with_relays(3).await?;
        let temp_dir = tempdir()?;

        let result = tokio::select! {
            res = services.take_ohttp_relay_handle() => Err(format!("Ohttp relay is long running: {res:?}").into()),
            res = services.take_directory_handle() => Err(format!("Directory server is long running: {res:?}").into()),
            res = expire_receiver_async(&services, &temp_dir) => res,
        };

        assert!(result.is_ok(), "receiver_expire_v2 failed: {:#?}", result.unwrap_err());

        async fn expire_receiver_async(services: &TestServices, temp_dir: &TempDir) -> Result<()> {
            let receiver_db_path = temp_dir.path().join("receiver_db");
            let (bitcoind, _sender, _receiver) = init_bitcoind_sender_receiver(None, None)?;
            let cert_path = &temp_dir.path().join("localhost.der");
            tokio::fs::write(cert_path, services.cert()).await?;
            services.wait_for_services_ready().await?;
            let ohttp_keys = services.fetch_ohttp_keys().await?;
            let ohttp_keys_path = temp_dir.path().join("ohttp_keys");
            tokio::fs::write(&ohttp_keys_path, ohttp_keys.encode()?).await?;

            let receiver_rpchost = format!("http://{}/wallet/receiver", bitcoind.params.rpc_socket);
            let cookie_file = &bitcoind.params.cookie_file;
            let payjoin_cli = env!("CARGO_BIN_EXE_payjoin-cli");
            let directory = &services.directory_url();
            let ohttp_relays = &services.ohttp_relay_urls();

            // Start receiver with short 15s expiry
            // It will post to directory, poll, detect expiry, auto-cancel
            let mut cli_receiver = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("receive")
                .arg(RECEIVE_SATS)
                .arg("--pj-directories")
                .arg(directory)
                .arg("--ohttp-keys")
                .arg(&ohttp_keys_path)
                .arg("--expire-in")
                .arg("5")
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("Failed to execute payjoin-cli receiver");

            let mut receiver_stdout =
                cli_receiver.stdout.take().expect("failed to take stdout of receiver");
            let timeout = tokio::time::Duration::from_secs(60);
            let expired_line = tokio::time::timeout(
                timeout,
                wait_for_stdout_match(&mut receiver_stdout, |l| l.contains("Session expired")),
            )
            .await?;

            // Process should exit on its own after handling expiry
            let _ = cli_receiver.wait().await;

            assert!(expired_line.is_some(), "receiver should print expiry message before exit");

            // A session that expires before it is established is reported as
            // expired, not as a failure of its directory.
            let output = Command::new(payjoin_cli)
                .arg("--root-certificate")
                .arg(cert_path)
                .arg("--rpchost")
                .arg(&receiver_rpchost)
                .arg("--cookie-file")
                .arg(cookie_file)
                .arg("--db-path")
                .arg(&receiver_db_path)
                .arg("--ohttp-relays")
                .arg(ohttp_relays)
                .arg("receive")
                .arg(RECEIVE_SATS)
                .arg("--pj-directories")
                .arg(directory)
                .arg("--ohttp-keys")
                .arg(&ohttp_keys_path)
                .arg("--expire-in")
                .arg("0")
                .output()
                .await?;
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(!output.status.success());
            assert!(stderr.contains("Session expired before it was established"), "{stderr}");
            assert!(!stderr.contains("No valid directories available"), "{stderr}");

            Ok(())
        }

        Ok(())
    }

    /// The sender signs only the inputs of its original transaction. A
    /// proposal that adds another input of the sender's wallet is refused,
    /// leaving the fallback transaction to broadcast.
    #[cfg(feature = "v1")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sender_signs_only_original_inputs_v1() -> Result<(), BoxError> {
        use std::sync::Arc;

        use http_body_util::{BodyExt, Full};
        use hyper::body::{Bytes, Incoming};
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper::{Request, Response};
        use hyper_util::rt::TokioIo;
        use payjoin::bitcoin::psbt::{Input, Psbt};
        use payjoin::bitcoin::{OutPoint, ScriptBuf, TxIn, TxOut};
        use payjoin_test_utils::local_cert_key;
        use serde_json::{json, Value};
        use tokio::net::TcpListener;
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio_rustls::rustls::ServerConfig;
        use tokio_rustls::TlsAcceptor;

        let (bitcoind, sender, receiver) = init_bitcoind_sender_receiver(None, None)?;
        let temp_dir = tempdir()?;

        // Split the sender's funds so that it holds a coin the original
        // transaction does not spend.
        let sender_address = sender.new_address()?;
        sender.call::<Value>("sendtoaddress", &[json!(sender_address.to_string()), json!(1.0)])?;
        let receiver_address = receiver.new_address()?;
        bitcoind.client.generate_to_address(1, &receiver_address)?;
        let sender_coins: Vec<(OutPoint, TxOut)> = sender
            .call::<Vec<Value>>("listunspent", &[])?
            .iter()
            .map(|utxo| {
                let outpoint = OutPoint {
                    txid: utxo["txid"].as_str().unwrap().parse().unwrap(),
                    vout: utxo["vout"].as_u64().unwrap() as u32,
                };
                let txout = TxOut {
                    value: Amount::from_btc(utxo["amount"].as_f64().unwrap()).unwrap(),
                    script_pubkey: ScriptBuf::from_hex(utxo["scriptPubKey"].as_str().unwrap())
                        .unwrap(),
                };
                (outpoint, txout)
            })
            .collect();
        assert_eq!(sender_coins.len(), 2);
        let payee_script = ScriptBuf::from_hex(
            receiver.call::<Value>("getaddressinfo", &[json!(receiver_address.to_string())])?
                ["scriptPubKey"]
                .as_str()
                .unwrap(),
        )?;

        let sender = Arc::new(sender);
        let signer = sender.clone();
        // A v1 receiver whose proposal adds the sender's other coin, finalized.
        let proposal_for = move |original: Psbt| -> (Psbt, OutPoint) {
            let mut proposal = original.clone();
            for input in &mut proposal.inputs {
                input.final_script_sig = None;
                input.final_script_witness = None;
            }
            let (outpoint, txout) = sender_coins
                .iter()
                .find(|(outpoint, _)| {
                    original.unsigned_tx.input.iter().all(|txin| txin.previous_output != *outpoint)
                })
                .cloned()
                .expect("sender holds a coin outside the original transaction");
            proposal.unsigned_tx.input.push(TxIn {
                previous_output: outpoint,
                sequence: original.unsigned_tx.input[0].sequence,
                ..Default::default()
            });
            proposal.inputs.push(Input { witness_utxo: Some(txout.clone()), ..Default::default() });
            let payee = proposal
                .unsigned_tx
                .output
                .iter_mut()
                .find(|txout| txout.script_pubkey == payee_script)
                .expect("original transaction pays the receiver");
            payee.value += txout.value - Amount::from_sat(1000);
            // Give the added input a valid final witness, signed by the
            // sender's own wallet over the final proposal transaction.
            let signed: Psbt = signer
                .call::<Value>(
                    "walletprocesspsbt",
                    &[
                        json!(proposal.to_string()),
                        json!(true),
                        json!("ALL"),
                        json!(true),
                        json!(true),
                    ],
                )
                .expect("walletprocesspsbt")["psbt"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let added = proposal.inputs.len() - 1;
            let witness = signed.inputs[added].final_script_witness.clone();
            assert!(witness.as_ref().is_some_and(|w| !w.is_empty()), "added input signed");
            proposal.inputs[added].final_script_witness = witness;
            (proposal, outpoint)
        };
        let added_outpoint = Arc::new(std::sync::Mutex::new(None));

        let cert = local_cert_key();
        let cert_path = temp_dir.path().join("localhost.crt");
        std::fs::write(&cert_path, cert.cert.der())?;
        let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
        let tls_config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.cert.der().to_vec())],
                PrivateKeyDer::try_from(cert.signing_key.serialize_der())?,
            )?;
        let tls_acceptor = TlsAcceptor::from(Arc::new(tls_config));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let server_outpoint = added_outpoint.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("sender connects");
            let stream = tls_acceptor.accept(stream).await.expect("TLS handshake");
            let service = service_fn(move |req: Request<Incoming>| {
                let proposal_for = proposal_for.clone();
                let server_outpoint = server_outpoint.clone();
                async move {
                    let body = req.into_body().collect().await?.to_bytes();
                    let original: Psbt = String::from_utf8(body.to_vec()).unwrap().parse().unwrap();
                    let (proposal, outpoint) = proposal_for(original);
                    *server_outpoint.lock().unwrap() = Some(outpoint);
                    Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(
                        proposal.to_string(),
                    ))))
                }
            });
            let _ = http1::Builder::new().serve_connection(TokioIo::new(stream), service).await;
        });

        let bip21 =
            format!("bitcoin:{receiver_address}?amount=0.0001&pj=https://localhost:{port}/");
        let cli_sender = Command::new(env!("CARGO_BIN_EXE_payjoin-cli"))
            .arg("--root-certificate")
            .arg(&cert_path)
            .arg("--bip78")
            .arg("--rpchost")
            .arg(format!("http://{}/wallet/sender", bitcoind.params.rpc_socket))
            .arg("--cookie-file")
            .arg(&bitcoind.params.cookie_file)
            .arg("--db-path")
            .arg(temp_dir.path().join("sender_db"))
            .arg("send")
            .arg(&bip21)
            .arg("--fee-rate")
            .arg("1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let output = tokio::time::timeout(
            tokio::time::Duration::from_secs(30),
            cli_sender.wait_with_output(),
        )
        .await??;
        server.abort();
        let stdout = String::from_utf8(output.stdout)?;
        println!("{stdout}");
        let stderr = String::from_utf8(output.stderr)?;
        eprintln!("{stderr}");

        let added_outpoint = added_outpoint.lock().unwrap().expect("receiver sent a proposal");
        assert!(!output.status.success(), "sender must refuse the proposal");
        assert!(stderr.contains("Refusing to sign"), "sender must refuse before signing");
        assert!(!stdout.contains("Payjoin sent"), "sender must not broadcast the proposal");
        assert!(
            stdout.contains("To broadcast the fallback transaction"),
            "sender must offer the fallback transaction"
        );
        let added_coin = sender.call::<Value>(
            "gettxout",
            &[json!(added_outpoint.txid.to_string()), json!(added_outpoint.vout)],
        )?;
        assert!(!added_coin.is_null(), "the added coin must remain unspent");

        Ok(())
    }

    /// `history` and `relay-stats` read only the database, so they run when
    /// bitcoind is unreachable.
    #[cfg(feature = "v2")]
    #[tokio::test]
    async fn database_commands_run_without_bitcoind() -> Result<(), BoxError> {
        let temp_dir = tempdir()?;
        for (command, expected) in
            [("history", "Session ID"), ("relay-stats", "No relay requests recorded yet.")]
        {
            let output = Command::new(env!("CARGO_BIN_EXE_payjoin-cli"))
                // Nothing listens on port 1.
                .arg("--rpchost")
                .arg("http://127.0.0.1:1")
                .arg("--db-path")
                .arg(temp_dir.path().join("db"))
                .arg("--ohttp-relays")
                .arg("https://relay.example.com")
                .arg(command)
                .stderr(Stdio::inherit())
                .output()
                .await?;
            assert!(output.status.success(), "{command} failed without bitcoind");
            let stdout = String::from_utf8(output.stdout)?;
            assert!(stdout.contains(expected), "unexpected {command} output: {stdout}");
        }
        Ok(())
    }
}
