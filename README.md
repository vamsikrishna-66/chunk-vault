# Chunk Vault

Back up individual files under immutable names in a local SQLite database. A rolling Gear hash finds chunk boundaries between 2 and 32 KiB. OpenSSL SHA-256 fingerprints identify chunks and a byte comparison checks each reuse. Ordered manifests preserve repeated references within a file.

## Linux quick start

Install g++, Make, libsqlite3-dev, libssl-dev and Python 3.10+ for tests.

    make test
    ./vault demo.db put first README.md
    ./vault demo.db put second README.md
    ./vault demo.db stats
    ./vault demo.db drop first
    ./vault demo.db get second restored.md
    cmp README.md restored.md
    ./vault demo.db compact

Stats report distinct chunks, references, stored payload bytes and logical bytes. SQLite metadata and free pages are separate. Dropping a backup decrements references in the same transaction as manifest removal. Zero-reference chunks are deleted. Compact runs VACUUM to return unused pages to the filesystem and needs temporary disk space.

The tests inject process exits immediately before commit during both insertion and removal. They also check shifted content, shared chunks, corruption, empty files and overwrite protection. The deterministic prefix-insertion example stored 527,683 payload bytes for 1,024,006 logical bytes.

Restore checks chunk fingerprints, sequence, size and count before publishing a temporary file with a hard link. Choose a new destination on a filesystem supporting hard links. Keep the source stable during ingestion. Only file contents are preserved. The database is local and unencrypted. Keep independent copies on separate media.

## Audit a vault

    ./vault demo.db verify

This opens an existing database read-only and checks a single snapshot. It checks foreign keys and chunk reference counts, then reconstructs every backup in sequence without writing output files. Each new backup stores a streaming SHA-256 of the original bytes. Both verify and get compare this digest after checking individual chunks. Swapping two valid chunks can preserve their fingerprints and the total length, but changes the file digest.

Exit status 0 means all available checks passed. Status 1 reports the first error. The audit reads shared data once per reference, so allow time proportional to logical size. It does not repair damage or protect against someone rewriting both data and checksums.

The first put upgrades the files table inside its transaction. Back up the database before upgrading and use the new executable for subsequent writes. Older backups remain readable with the original checks. The audit counts these separately and get warns about them because their original order cannot be independently verified. To add this protection, back up a known-good original under a new name.
