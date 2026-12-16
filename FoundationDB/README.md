# Bundled Apple FoundationDB Runtime

Heartstrings ships with the open-source **Apple FoundationDB** client and server runtime (**Apache License 2.0**, version `7.3.69`) so that `db_backend=foundationdb` works out of the box without a separate system installation.

## Directory Layout

```text
FoundationDB/
├── bin/
│   ├── fdbserver          # FoundationDB database server
│   ├── fdbcli             # FoundationDB CLI administration tool
│   └── fdbmonitor         # FoundationDB process monitor
├── lib/
│   └── libfdb_c.dylib     # FoundationDB C client library (loaded via dlopen)
├── include/foundationdb/  # Official C API headers (API version 730)
├── fetch_foundationdb.sh  # Re-fetch/update binaries for macOS or Linux
└── start_local_fdb.sh     # Launch a self-contained local FDB node
```

When `heartstrings_server_release` is built with CMake, `FoundationDB/lib/`, `FoundationDB/bin/`, and `start_local_fdb.sh` are automatically copied to `<build_dir>/foundationdb/`. Heartstrings automatically searches `<exe_dir>/foundationdb/lib/libfdb_c.dylib` (or `.so`) first before falling back to system library paths.

## Quick Local Start

```sh
./build/foundationdb/start_local_fdb.sh
```

Then enable FoundationDB CRUD in `heartstrings.conf`:

```text
:: db_crud=on
:: db_backend=foundationdb
:: fdb_cluster_file="foundationdb/local_data/fdb.cluster"
```

## License

FoundationDB is Copyright Apple Inc. and the FoundationDB project authors, licensed under the **Apache License, Version 2.0** (https://www.apache.org/licenses/LICENSE-2.0). Source code is available at https://github.com/apple/foundationdb.
