# Release and versioning guidance

This template uses Semantic Versioning while it remains pre-1.0. A minor version represents a material, reviewable expansion of template capability or safety contracts; a patch version represents compatible fixes or documentation corrections.

## Release checklist

1. Confirm `azure.yaml` `metadata.template`, the top entry in `CHANGELOG.md`, and the proposed Git tag use the same version.
2. Run the pinned PowerShell parser, PSScriptAnalyzer 1.25.0, Pester 6.2.0, Bicep, azd 1.30.0 isolated-environment, diff, and packaged-content checks.
3. Confirm tests and CI perform no live Azure, Entra, Graph, Intune, router, connector, or tenant deployment.
4. Review API maturity and supported-cloud statements against current official Microsoft documentation.
5. Review every committed fixture and sample for identifying values, credentials, private certificate material, and other secret-shaped content.
6. Merge the complete stack in order. Confirm that the active `v*` tag ruleset blocks updates and deletion before the maintainer creates an annotated tag for the exact reviewed default-branch commit.
7. Confirm the tag workflow succeeded. It verifies the archive provenance before upload.
8. Create release notes from the changelog and identify beta/preview gates and production limitations prominently.

Do not publish when validation is incomplete, the stack is partially merged, API maturity is uncertain, or a live deployment is required to make the release appear successful. The [tag workflow](../.github/workflows/release-attestation.yml) verifies the annotated tag and uploads and attests the source archive. Branch pushes and pull requests cannot start that job. Create the annotated tag on the tested commit. Local signing is optional. Verify the downloaded archive with `gh attestation verify <archive> --repo nathanmcnulty/azd-global-secure-access` before redistribution.

## Changelog policy

- Keep an `Unreleased` section for changes not yet tagged.
- Group entries under Added, Changed, Fixed, Security, Deprecated, or Removed as applicable.
- Describe safety boundaries and operator-visible behavior, not only implementation details.
- Never imply that a preview Graph API, diagnostic category, or tenant capability is generally available merely because a fixture or test covers its schema.

## Optional update notice

The source release artifact can also contain an independently attested update
notice. Follow the [upgrade and notice guide](solution-upgrades.md) to opt in
through the tag annotation and verify the notice alongside the source archive.
