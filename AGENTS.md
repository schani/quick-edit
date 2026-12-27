# Agents

Push self-contained progress directly to `main`. No branches or pull requests.

## Format compatibility

Never make breaking changes to persisted data formats — on-disk files (`*.qe`), S3 sync bucket objects (`head`, `log/*`, `snap/*`), IndexedDB vault/store schemas, or `qesync1.*` sync codes. New versions must always read and seamlessly migrate data written by older versions without failing or requiring a manual bucket reset.
