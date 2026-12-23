# Nagi — Quietly, files move.

## v1.7.0 · Add files across folders

- Reopen **Add files** or **Add folder** to accumulate sources across folders on the same drive, including a data file and a detached SHA-256 checksum.
- Share only the chosen files and folder contents, preserving their paths relative to the common parent. Use separate batches for different drives.
- To resume, select the same source list and destination. Adding or removing sources may create a new batch while keeping the original progress intact. Nagi's own resume journals are not ordinary shareable files.

## v1.6.0 · Import a PolymarketTransfer checkpoint

Close the old app on both PCs. Share only the unfinished original file. On the receiver select 匯入舊版進度（PM1） and the folder containing its .pmbridge.part and .pmbridge.part.sha256. Pair, review and resume. Nagi validates the PM1 header, copies the verified 16 MiB prefix and downloads the remainder. A bad first block stops the import. The original pair remains untouched. Allow space for the full new file plus 64 MiB. Retry with the same selections after interruption. The verified result lives in a separate Nagi batch. Moving it out prevents offline verification of that batch.

[Windows x64](https://github.com/tsy9542/nagisend/releases/latest) · [繁體中文](README.md) · [MIT](LICENSE) · [Code signing policy](SIGNING.md) · [Privacy](SIGNING.md#privacy-policy)

![Nagi 1.3 numeric comparison during a local test, expired digits](docs/nagi-compare.webp)

The offline UI embeds [GenSen Rounded](https://github.com/ButTaiwan/gensen-font) subsets under the [SIL OFL 1.1](fonts/OFL.txt). The 凪 mark and additional characters in file names use system fallback fonts.

Since v1.3.1 Nagi uses the native Windows IFileOpenDialog for multi-file and folder selection. Use Alt + Tab to find an obscured dialog, or paste absolute paths directly.

Nagi sends files directly between two PCs on a trusted LAN. The Go binary serves a local browser interface in Traditional Chinese. No cloud account or external storage is needed.

1. Unzip the same release on both PCs. Launch Nagi.exe and keep the console open. Its private local URL can reopen the panel.
2. On the sender (傳送), use 加入檔案 (Add files) or 加入資料夾 (Add folder) repeatedly to accumulate sources across folders on the same drive. Edit the paths (one per line) or use 清空 (Clear) to start over. Only selected files and folder contents are shared; relative paths from the common parent are retained. Use separate batches for different drives. You can also drop items onto Nagi.exe in Explorer. Review hidden files before sharing. Choose your LAN adapter and press 開始分享. Reading the source once creates the SHA-256 manifest.
3. On the receiver (接收), choose the destination parent. Select the sender's IP from discovery or enter it manually. Include the port if displayed. Use 雙端確認 on both PCs, select 發起配對 on the receiver and compare all six digits within 90 seconds. Reject unexpected or mismatched prompts. Select 數字相同 on both devices only if all digits match. Review the resulting manifest and select 接收或續傳.
4. Wait for 驗證完成. Each file is read back and checked before publication. By default sharing stops after every authorized session acknowledges all files. Revoke individual sessions with 撤銷. Manual codes bind to the first IP and rotate on revocation. Use 停止分享 if a peer leaves without acknowledging. Closing the browser alone does not stop the process.
5. To resume, select the same sources and destination parent, pair again and preview. Keep the .nagisend.part and .sha256 files. For offline verification (只驗證) select the directory containing .nagisend.json.

## Updates and file locations

Install v1.5.0 once on both PCs in writable private folders. Keep the name Nagi.exe. Update settings (更新設定) default to checking GitHub at launch and notifying you. Opt in on both PCs to automatic installation at startup while idle, or choose manual checks only. Updates replace just the EXE, take effect on the following launch, and keep a .bak copy. If busy, check again after the transfer. v1.4.0 can upgrade using the existing GitHub digest check. Official v1.5.0 builds also require a Sigstore manifest signed by the main release workflow for subsequent upgrades. Self-signed Authenticode does not establish publisher trust. See [review and recovery notes in Chinese](REVIEW.md).

The receiver shows the full destination before you accept. Use a separate batch by default, or direct mode for a dedicated new or empty folder. Direct mode also allows an exact matching manifest for resuming. Keep .nagisend.json for offline checks. Existing Nagi- and NagiSend- batches can be resumed under their original parent.

## Protocol and limits

Private IPv4, repeated UDP 49277 discovery while waiting, and TCP 49276 data with automatic fallback to an OS-assigned port. Update both PCs to 1.5.0. The default pairing flow uses a SHA-256 commitment to the receiver nonce, a sender challenge and the TLS 1.3 exporter bound to both values. The temporary self-signed certificate is initially untrusted. Human comparison is essential. The sender releases a bearer credential over this same channel only after both approvals. Later transfers pin the certificate fingerprint. This custom protocol has not been independently audited. One pending request per share, four seconds between attempts. Stop sharing to revoke all prior grants. No permanent device trust.

Optional manual mode (手動輸入長碼) bypasses numeric comparison and requires private delivery of the entire long code. A ninth group carries the fallback port in hex without changing the original credential. Copy pairing information (複製配對資訊) on the sender and paste it into the receiver’s code field via a trusted private channel, or enter it manually. Clipboard content does not automatically travel between computers through Nagi. Avoid shared clipboard history. Stop unused shares, including older windows. Broadcasts advertise availability and an optional fallback port. Discovery does not establish identity. Share the pairing code privately. It pins the ephemeral TLS 1.3 certificate and carries a bearer secret. Anyone with it can read the share until stopped. Use trusted local directories and keep backups. Received files are not scanned for malware. An offline manifest can itself be changed.

Three workers handle separate files. Each commits 16 MiB blocks sequentially and checks saved blocks on resume. Existing final files are never replaced. Up to 10,000 files, 500 GiB each and 8 MiB of manifest. Excludes links, reparse points, empty directories, names containing a tilde or .nagisend, permissions, streams and timestamps. Hotspot isolation may block direct connections. Use a trusted router if needed.

## Build and test

Go 1.24+ standard library. Run build.cmd on Windows or use the commands below on Linux. Local builds are unsigned and fail closed on update installation. See CI for the sigstore build tag and release dependencies. Test on noncritical data first.

```sh
go test -race ./...
go vet ./...
go test -run '^$' -bench . -count 3
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o Nagi.exe .
```

The benchmark measures in-memory hashing only. See the Chinese guide for the architecture diagram and sample measurements.
