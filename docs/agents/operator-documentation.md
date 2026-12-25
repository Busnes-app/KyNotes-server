## Operator documentation

`docs/ASSURANCE-CASE.md` and `docs/VERIFYING-RELEASES.md` make claims about the code and the release workflow; a change that moves a trust boundary, a security requirement, the image build or its attestation identity updates them in the same change.

`INSTALL.md` is the root-owned standalone entry point. When installation prerequisites, bootstrap, persistence or verification change, update it together with `README.md` and the linked operator guides.

`CHANGELOG.md` holds the release notes. A pull request never edits it: its entry goes into a file of its own in `changelog.d/` (`changelog.d/README.md`), so open pull requests don't conflict.
