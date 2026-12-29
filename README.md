# Lightway

Lightway is a modern VPN protocol in Rust, to deliver a VPN experience that’s faster, more secure, and more reliable.

## Quick Start

Want to try Lightway VPN quickly? Download pre-built binaries from our [nightly releases](https://github.com/expressvpn/lightway/releases/tag/lightway-nightly) and follow the [Quick Start Guide](docs/quick_start_guide.md) for step-by-step setup instructions.

## Structure

This repository contains multiple crates as follows:

 - lightway-core - Core VPN protocol library
 - lightway-client - Client application
 - lightway-server - Server application
 - lightway-boring - BoringSSL-backed TLS/DTLS layer (optional TLS backend, see [TLS backends](#tls-backends))

In addition there is:

 - tests - dev and e2e test infrastructure

## Documentation

Protocol and design documentation can be found in the
[`docs`](docs/README.md) folder.


## Supported platforms

Lightway Rust implementation currently supports Linux OS and macOS.
Both x86_64 and arm64 platforms are supported and built as part of CI.

Support for other platforms will be added soon.

## TLS backends

Lightway supports two TLS/DTLS backends, selected at compile time via cargo
features:

 - **wolfSSL** (default) - the main, recommended backend. Enabled by the
   `wolfssl` feature (on by default).
 - **BoringSSL** - now supported as an alternative backend, provided by the
   `lightway-boring` crate. Enabled by the `boringssl` feature.

The two backends are mutually exclusive: exactly one of `wolfssl` or
`boringssl` must be enabled, otherwise the build fails with a compile error.
To switch to BoringSSL, disable the default features (which include
`wolfssl`) and enable `boringssl` instead:

The equivalent Earthly targets are `+build-wolfssl` and `+build-boringssl`,
with matching `+test-wolfssl` / `+test-boringssl` targets for the test
suites.

See [TLS backends](docs/tls_backends.md) for more details on how the feature
gates are wired through the crates.

## Development steps

Lightway core and reference applications can be built using [Earthly](https://github.com/earthly/earthly)
without setting up the complete development environment locally.

Refer to [Earthly](https://docs.earthly.dev/) documentation on how to install earthly.

```bash
earthly +build-wolfssl
```

For running unit-tests,

```bash
earthly +test-wolfssl
```

To format code:
```bash
cargo fmt
```

For more information about the different Earthly targets available, run:
```bash
earthly doc
```

Note: Lightway can also be built using standard cargo tools. To use the same cross-compilation defaults as Earthly, write this into `.cargo/config.toml`:

```toml
[target.aarch64-unknown-linux-gnu]
linker = "aarch64-linux-gnu-gcc"
runner = "qemu-aarch64-static"

[target.riscv64gc-unknown-linux-gnu]
linker = "riscv64-linux-gnu-gcc"
runner = "qemu-riscv64-static -L /usr/riscv64-linux-gnu -cpu rv64"
```

## Mobile
The android mobile library(.aar) can be built with two TLS backends:
- **WolfSSL** (default): `cargo make build-android` or `cargo make build-android-wolfssl` produces `lightway-wolfssl-release.aar`
- **BoringSSL**: `cargo make build-android-boringssl` produces `lightway-boringssl-release.aar`

Both `nix develop .#android -c build` and `cargo make build-android` build the default WolfSSL variant. Run these commands under project root.

We rely on cargo and **gradlew**, so the `cargo clean` is not enough to clean all the artifacts, the extra `gradlew clean` is needed.
All the artifacts (including desktop) can be clean by `cargo make clean` or `nix develop .#android -c clean`.
If you want to set up the environment not from nix, you can set up cargo-make, Java, Android SDK and NDK on any Linux distro.
If you need specific versions in used please check [here](/nix/modules/devshells.nix#L31-L86).
Besides, we are using UniFFI, and it is still possible with other approach.

## Configuration

### Lightway-server

`Lightway-server` can be configured using config-file as follows:

```bash
lightway-server --config-file './tests/server/server_config.yaml'
```

[Example config file](./tests/server/server_config.yaml):

We can also override configs (except config-file), either by using env variables or by using cli arguments.
Env variables should have the prefix `LW_SERVER_`.
Cli arguments has the highest priority.

#### Authentication

Users are authenticated either using username and password or JWT
tokens. Both schemes may be used simultaneously but each connection is
authorized by one or the other (chosen by the client).

##### User / Password

A user database may be provided via the `user_db` option. This is in
a format compatible with Apache htpasswd files and so can be managed
using [`htpasswd(1)`][] or the tool of your choice.

The format is one user per line with username and password hash
separated by a colon, e.g.: `username:hash(password)`.

```console
$ htpasswd -B -c lwpasswd my_user
New password:
Re-type new password:
Adding password for user my_user
$ cat lwpasswd
my_user:$2y$05$V6da9E.ys3QUnhgAfSGm6eM5dhkHa6Oc90kKNpb8bmcCgPsreU7Sa
```

Note that only the hashes supported by the [`pwhash`][] crate are
supported and that this notably excludes the custom Apache MD5 hash
which `htpasswd(1)` uses by default. Use an option such as `-B`, `-2`
or `-5` to pick a different algorithm.

[`htpasswd(1)`]: https://httpd.apache.org/docs/2.4/programs/htpasswd.html
[`pwhash`]: https://crates.io/crates/pwhash

> [!CAUTION]
> The widely used but basic `htpasswd(1)` username / password database format
> was chosen here to provide an easy-to-setup reference implementation of
> Lightway. Users are encouraged to modify this implementation with more advanced
> username / password authentication mechanisms and their own choice of password
> hashing algorithms to suit their security needs.

Please note that when providing env variables it should be in upper case and using "_" as a word separator,
while using as cli config, it should be in lower case with "-" as the word separator.

> [!CAUTION]
> Passing the `--auth.password` option on the CLI will expose your password
> to other users on the system. It is recommended to provide the
> password via the configuration file or via `LW_CLIENT_AUTH__PASSWORD`
> environment variable.

##### JWT Token

An RSA public key may be provided using the `token_rsa_pub_key_pem`
option. Any JWT (see [RFC 7519][]) with algorithm type "RS256" signed
with the corresponding private key will be authorized to connect.

The token's header must consist of at least:

```json
{
  "alg": "RS256",
  "typ": "JWT"
}
```

The token's payload must contain at least a valid (in the future)
"exp" claim:

```json
{
  "exp": 123456789,
}
```

The keys and tokens can be generated by any RSA and JWT tooling.

For example:

- https://mkjwk.org/ can generate suitable key. Using "Show
  X.509" presents the public and private key in PEM format as required.
- https://jwt.io/ can then be used to generate individual
  tokens. (Note that by default the "alg" field is "HS256" not "RS256"
  as required here.

[RFC 7519]: https://datatracker.ietf.org/doc/html/rfc7519

#### Example:

```bash
LW_SERVER_LOG_LEVEL=trace lightway-server --config-file './tests/server/server_config.yaml'
```
The above command loads the config file and then overrides the log_level from env variable to `trace` level.

```bash
LW_SERVER_LOG_LEVEL=trace lightway-server --config-file './tests/server/server_config.yaml' --log-level=off
```
The above command loads the config file and then overrides the log_level from cli args to `off` level.
Since cli arguments have the highest priority, env variable config will be ignored.

### Lightway-client

`Lightway-client` can also be configured using config-file similar to `Lightway-server` as follows:

```bash
lightway-client --config-file './tests/client/client_config.yaml'
```

[Example config file](./tests/client/client_config.yaml):

Each key of the config file is in a group, for example `log.level` and `tun.name`.
Lightway-client also supports overriding the config using either env variables or cli arguments:

```bash
# cli argument: the path of the key
lightway-client --config-file client_config.yaml --log.level=debug
# env variable: the prefix `LW_CLIENT_`, and `__` between the groups
LW_CLIENT_LOG__LEVEL=debug lightway-client --config-file client_config.yaml
```

A cli argument with no value sets the key to `true`, for example `--pmtud.enabled`.
`lightway-client --generate jsonschema --config-file schema.json` writes the list of the keys.

By default the client will use the existing MTU on the tunnel device, this can be overridden with
the `--inside-mtu` option but note that this requires additional privileges, specifically the
`CAP_SYS_ADMIN` capability.

Running the client on linux platforms with `network.dns_config_mode: default` will require `CAP_DAC_OVERRIDE`
and ` CAP_FOWNER` permissions, to properly modify `resolv.conf`.

> [!CAUTION]
> Passing the `--auth.password` option on the CLI will expose your password
> to other users on the system. It is recommended to provide the
> password via the configuration file or via `LW_CLIENT_AUTH__PASSWORD`
> environment variable.

> [!Note]
> macOs has restrictions on tunnel name. It will only allow the format `utun[0-9]+`.
> To avoid guessing the available number, do not provide `tun.name` config and let the
> system decide the tunnel name.
## E2E Testing

To run all e2e tests:
```bash
earthly --allow-privileged +e2e
```

Or to run a single e2e test:
```bash
earthly --allow-privileged ./tests+run-tcp-test
```

Check `tests/Earthfile` or `earthly doc ./tests` for other `run-*-test` targets.

To start the stack for your own testing:
```bash
earthly -P ./tests/+save-all-test-containers  && SERVER_ARGS="--config-file server_config.yaml" CLIENT_ARGS="--config-file client_config.yaml" docker compose -f tests/e2e/docker-compose.yml up
```

Then you can use e.g.

```
docker compose -f tests/e2e/docker-compose.yml exec client bash
```

To run things within the containers

## Nix flake

Lightway can be built and tested using Nix commands:

```bash
nix build .#lightway-server
nix build .#lightway-client
```

To run the server or client:
```bash
nix run .#lightway-server -- -c config.yaml
nix run .#lightway-client -- -c config.yaml
```

Both Linux and macOS are supported.

### Available Build Targets

The flake provides multiple build variants using a consistent platform-libc naming convention:
`lightway-{client,server}-{arch}-{os}-{libc}[-variant]`

#### Convenience Aliases (recommended for most users)

```bash
# Short names that automatically select the right package for your platform
nix build .#lightway-client        # Native build for current platform
nix build .#lightway-server        # Native build for current platform
nix build .#lightway-client-msrv   # MSRV build for current platform
nix build .#lightway-server-msrv   # MSRV build for current platform
```

#### Native Linux Builds (x86_64-linux and aarch64-linux)

```bash
# Dynamic glibc builds (latest Rust)
nix build .#lightway-client-x86_64-linux-gnu
nix build .#lightway-server-x86_64-linux-gnu
nix build .#lightway-client-aarch64-linux-gnu
nix build .#lightway-server-aarch64-linux-gnu

# MSRV builds
nix build .#lightway-client-x86_64-linux-gnu-msrv
nix build .#lightway-server-aarch64-linux-gnu-msrv

# Static musl builds (no external dependencies)
nix build .#lightway-client-x86_64-linux-musl
nix build .#lightway-server-x86_64-linux-musl
nix build .#lightway-client-aarch64-linux-musl
nix build .#lightway-server-aarch64-linux-musl
```

#### Native macOS Builds (aarch64-darwin / Apple Silicon)

```bash
# Native macOS builds (latest Rust)
nix build .#lightway-client-aarch64-darwin
nix build .#lightway-server-aarch64-darwin

# MSRV builds
nix build .#lightway-client-aarch64-darwin-msrv
nix build .#lightway-server-aarch64-darwin-msrv
```

#### Cross-Compilation Targets

##### Linux Cross-Compilation

All platforms can cross-compile to Linux targets. These use Rust target triple naming
(e.g., `aarch64-unknown-linux-musl`):

```bash
# From any platform, build x86_64 Linux targets
nix build .#lightway-client-x86_64-linux-gnu    # dynamic glibc
nix build .#lightway-client-x86_64-linux-musl   # static musl

# From any platform, build aarch64 Linux targets
nix build .#lightway-client-aarch64-linux-gnu   # dynamic glibc
nix build .#lightway-client-aarch64-linux-musl  # static musl
```

##### Darwin Cross-Compilation (aarch64-darwin only)

Apple Silicon Macs can cross-compile to Intel Mac (x86_64-darwin):

```bash
# From Apple Silicon, build Intel Mac binaries
nix build .#lightway-client-x86_64-darwin
nix build .#lightway-server-x86_64-darwin
```

**Use cases for cross-compilation:**
- CI/CD pipelines building for multiple architectures from a single runner
- Building ARM binaries on x86_64 hardware (and vice versa)
- Creating static binaries for containerized deployments on macOS
- Testing builds for different architectures without native hardware

**Note:** All `-musl` builds produce static-pie linked binaries with no external dependencies

### Development environment

Set up a local development environment using the Nix flake:

```bash
nix develop
cargo build --bin lightway-server
```

This installs all necessary tools required to develop Lightway.

Development shells are available for different use cases:

```bash
# Default development shell (stable Rust)
nix develop

# Nightly Rust toolchain (needed for fuzzing)
nix develop .#nightly

# MSRV toolchain for compatibility testing
nix develop .#msrv

# Musl development shell (Linux only, for static builds)
nix develop .#musl
```

The musl development shell automatically configures the build environment for static musl compilation.

## Contributing

We appreciate feedback and contribution to this repository! Before you get started, please see link:

[CONTRIBUTING](./CONTRIBUTING.adoc)

## Reporting a vulnerability

To report security vulnerabilities, please see section on link:

[Reporting a vulnerability](SECURITY.adoc#reporting-a-vulnerability)

## Dev-Testing

For running both client and server in the same machine and test end to end, follow these steps:

```bash
export LW_DANGEROUSLY_DISABLE_PERMISSIONS_CHECKS=1
```

Configuration files must be trustworthy (per [`fs-mistrust`'s
definition][]) but many path elements are owned by the user while the
tests are run as root via sudo. For dev test we disable those checks.

[`fs-mistrust`'s definition]: https://docs.rs/fs-mistrust/latest/fs_mistrust/index.html

Then:

```bash
sudo ./tests/setup.sh
```

The above script by default creates four network namespaces:
    - lightway-server
    - lightway-middle
    - lightway-client
    - lightway-remote

The lightway-remote namespace simulates "The Internet". Run any services which you'd like the client to access over the tunnel here.

The lightway-middle namespace facilitates a multi-hop network path: client <-> middle <-> server. Settings can be modified in the middle namespace to simulate interesting network conditions (e.g. lower path MTU, see below)

Start server using this command,
```bash
cargo build --bin lightway-server && sudo -E ip netns exec lightway-server ./target/debug/lightway-server --config-file './tests/server/server_config.yaml'
```

Start client using this command,
```bash
cargo build --bin lightway-client && sudo -E ip netns exec lightway-client ./target/debug/lightway-client --config-file './tests/client/client_config.yaml'
```

Then enter into `lightway-client` namespace and trying pinging google.com
```bash
sudo ip netns exec lightway-client bash
ping google.com -c 3
```

Verify `wan` interface in `lightway-remote` namespace receiving the packet and replying:
```bash
sudo ip netns exec lightway-remote bash
tcpdump -i wan -nvvl
```

Run `wireshark` within a network namespace:
```bash
sudo -E ip netns exec lightway-client su -c wireshark $USER
```

Change the client's source address:
```bash
sudo ip netns exec lightway-client ip addr add 192.168.0.3/24 dev veth
sudo ip netns exec lightway-client ip addr del 192.168.0.2/24 dev veth
```

To cleanup the test setup after testing, use
```bash
sudo ./tests/setup.sh delete
```
> Note: This will work only on linux machine with kernel supporting network namespaces.
> And sudo permission is required to run all netns commands

To setup multiple additional namespaces:
```bash
sudo env EXTRA_CLIENTS=3 ./tests/setup.sh
```

Will create `lightway-client1`, `lightway-client2` and
`lightway-client3` in addition to the base `lightway-client`.

To test Path MTU Discovery (UDP only) you can set the second hop MTU
with e.g.

```bash
sudo ip netns exec lightway-middle ip link set mtu 1300 dev veth-s2m
sudo ip netns exec lightway-server ip link set mtu 1300 dev veth-s2m
```

### Testing with PROXY protocol enabled

Lightway server supports the [PROXY protocol][] via the
`proxy_protocol` configuration option.

In the containerized test environment this can be tested by running a
proxy protocol frontend.

For example using https://pypi.org/project/proxy-protocol/ to proxy
from TCPv4 port 443 to a lightway server listening on TCPv6 localhost:

```bash
python3 -m venv --prompt proxy-protocol proxy-protocol
./proxy-protocol/bin/pip3 install proxy-protocol
sudo ip netns exec lightway-server ./proxy-protocol/bin/proxyprotocol-server --service 0.0.0.0:443 '[::1]:443'
```

Then configure lightway-server with `bind_address: [::1]:443` and
`proxy_protocol: true`. The client can connect to `server:443` via
TCPv4 as usual.

[PROXY protocol]: https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt

## Debugging

### Decrypting TLS1.3 data packets

`Lightway-client` supports creating a keylog file, which can be used in Wireshark for decrypting the TLS1.3 data traffic.
Note that this is supported only with feature `debug` enabled.

For example:

```bash
cargo run --features debug --bin lightway-client -- --config-file=tests/client_conf.yaml --debug.keylog="/tmp/client.log"

```

The resulting file can then be exported to Wireshark to decrypt data traffic. The following wireshark documentations explains about exporting keylog file:

https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection.html#ChIOExportTLSSessionKeys
https://wiki.wireshark.org/TLS#using-the-pre-master-secret

### TLS debug logging

`lightway-client` supports a `--debug.tls` option and `lightway-server`
supports a `--tls-debug` option when built with their respective `debug`
feature enabled. This enables TLS's debug logging.
