# Activating SignPath

1. After acceptance, enable MFA on both services. Restrict the GitHub integration to tsy9542/nagisend. Use GitHub-hosted jobs and restrict the SignPath policy to this repository, main and .github/workflows/ci.yml. Require manual release approval by the maintainer.
2. Import [the artifact configuration](signpath.xml) into SignPath. The ZIP must contain Nagi.exe at its root. Use the four-part version from VERSION without v, with a final .0.
3. Under Settings → Secrets and variables → Actions, set SIGNPATH_API_TOKEN as a secret for a submitter only. Add repository variables SIGNPATH_ORGANIZATION_ID, SIGNPATH_PROJECT_SLUG, SIGNPATH_SIGNING_POLICY_SLUG and SIGNPATH_ARTIFACT_CONFIGURATION_SLUG from the approved project. Never put tokens in commits, logs or issues.
4. Set NAGI_SIGNPATH to true last. While unset or false the existing PFX or test path remains active. Protect settings against changes. With true, a failed request stops release. Use a new VERSION on main and approve within two hours. Confirm source SHA and version before approving. Never approve a test certificate for public distribution.
5. Verify the published ZIP checksum, Windows Get-AuthenticodeSignature status Valid, signer and timestamp. Check the Sigstore proof and upgrade workflow. Keep v1.5.0 unchanged. Update the status in SIGNING.md after the first verified Foundation release.

[Action documentation](https://docs.signpath.io/trusted-build-systems/github) · [Terms](https://signpath.org/terms)
