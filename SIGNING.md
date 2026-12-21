# Code signing policy

Nagi transfers files directly between Windows PCs on trusted LANs. [Download and release notes](https://github.com/tsy9542/nagisend/releases/latest).

SignPath integration is proposed. No approval is claimed. The v1.5.0 executable has a self-signed test certificate. Never install it as a trusted root. Sigstore authenticates the update manifest separately.

Attribution only for releases explicitly signed under this program:

Free code signing provided by [SignPath.io](https://signpath.io), certificate by [SignPath Foundation](https://signpath.org)

## Responsibilities

[tsy9542](https://github.com/tsy9542) is the individual author, maintainer, reviewer of external contributions and release approver. Review source, dependencies, resources and workflows before merging external changes. Require MFA on GitHub and SignPath. Manually approve each signing request after checking the main commit, version and build origin. Only Nagi.exe built from this repository on GitHub-hosted runners is in scope.

## Privacy policy

Discovery broadcasts can expose addresses and service ports to LAN peers. Selected files, paths, sizes and hashes go directly to the paired receiver. Manifests, partial files and verification records remain on local storage. No project analytics or cloud file relay is used.

By default v1.5.0 checks GitHub Releases on startup. GitHub and download providers may receive your IP, request time, URL and Nagi version via User-Agent. Update requests exclude shared files and pairing secrets. See [GitHub privacy](https://docs.github.com/en/site-policy/privacy-policies/github-general-privacy-statement). Select 更新設定 → 只手動檢查 to disable startup checks. Automatic installation requires opt-in.

To disable checks before first launch, set the preference in PowerShell:

```powershell
$dir = Join-Path $env:APPDATA 'NagiSend'
New-Item -ItemType Directory -Force $dir | Out-Null
[IO.File]::WriteAllText((Join-Path $dir 'updates.txt'), 'manual', [Text.Encoding]::ASCII)
```

To uninstall, stop transfers, quit Nagi and remove the extracted program and backup executable. Optionally delete the preference file. Keep received files and verification records.
