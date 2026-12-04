# Cert Helper

A small CLI to create private keys, certificate signing requests (CSRs) and,
optionally, self-signed certificates, and to turn the certificate your CA
sends back into the files your server needs.

The goal is to provide a simple tool that can
- (a) standardise certificate and certificate signing request generation and
- (b) to make it more accessible than most tooling and guides.

- Supported key types are EC (P-384 with SHA-384, default) and RSA (4096 bit
  with SHA-256).

Built on [cryptography], [click] and [PyYAML].

## Install

Requires [uv] (which fetches Python 3.13+ if needed), or Python 3.13+ with
[pipx]. Recommended:

```shell
uv tool install cert-helper
```

Or with pipx:

```shell
pipx install cert-helper
```

This puts `cert-helper` on your `PATH`. Upgrade later with
`uv tool upgrade cert-helper` or `pipx upgrade cert-helper`.

Try it once without installing:

```shell
uvx cert-helper --help
```

To install the latest development version from Git, use
`uv tool install git+https://github.com/Alveel/cert-helper.git`.

On Windows, files do not get mode 0600; they get the permissions of the
folder they are written to. Keep the output folder in your own profile
(for example under `C:\Users\<you>`): run `cert-helper` from there or pass
`-o DIR`.

### Install from a private index

If the package is published to a private package index, point uv at it:

```shell
uv tool install cert-helper --default-index https://<your index>/simple
```

Or set `UV_DEFAULT_INDEX` once (for example in your shell profile) and use
plain `uv tool install cert-helper`.

## Quick start

Run `cert-helper` without a command for a guided wizard. It asks whether to
request a new certificate (key + CSR), finish one with the certificate your
CA sent, or show the help. On the first run, request and finish first ask
for your organisation's details. Finish offers the keys from earlier runs, newest first. Formats are picked
from a numbered list; a `p12` password is asked twice, hidden.

Without a terminal (piped or no stdin), `cert-helper` prints help and exits
with an error; use the commands below in scripts.

## Configure

The subject fields (country, organisation, …) come from a settings file.
`init` asks for them and writes the file (on Linux,
`~/.config/cert-helper/settings.yaml`, or `--settings PATH`). Empty answers
leave the field out.

```shell
cert-helper init

# Without questions
cert-helper init --country NL --organization "Foo Bar Ltd."
```

`init` refuses to overwrite an existing file; pass `--force` to redo it.

The settings file is looked up in this order:

1. `--settings PATH` or `$CERT_HELPER_SETTINGS`
2. `./settings.yaml` in the current directory
3. the per-user file (`cert-helper --help` shows its path on your system)

If none exists, `request` stops and asks you to run `cert-helper init`; the
wizard asks the `init` questions itself.

To share your organisation's settings, keep one `settings.yaml` somewhere
colleagues can reach and point `CERT_HELPER_SETTINGS` at it, or have everyone
copy it to their per-user location.

## Use

1. `cert-helper request` creates a private key and CSR.
2. Send the CSR to your CA.
3. `cert-helper finish` writes the certificate your CA sends back in the
   formats your server needs. See
   [Getting your certificate signed](#getting-your-certificate-signed).

```shell
# Key + CSR for one or more domains (first is the common name)
cert-helper request -d example.org -d www.example.org

# Wildcard, RSA key, plus a self-signed certificate valid for 90 days
cert-helper request -d '*.example.org' -d example.org -t rsa --sign -v 90

# Self-signed certificate as separate files and as one key+certificate file
cert-helper request -d example.org --sign --format pem,combined

# Self-signed certificate as password-protected PKCS#12
CERT_HELPER_P12_PASSWORD=… cert-helper request -d example.org --sign --format p12

# New CSR (e.g. after changing settings) for an existing key
cert-helper request -d example.org --key path/to/example.org.key.pem

# Answer questions instead
cert-helper
```

Global options (`-o`, `--settings`, `--debug`) go before the command:
`cert-helper -o DIR request …`. `cert-helper COMMAND --help` shows examples.

The CSR (and certificate) are printed to stdout. Each run writes to a new
directory under `./out/` (change with `-o DIR` or `$CERT_HELPER_OUTPUT`),
named after the local time to the minute (two runs for the same domain in
one minute: wait a minute and try again):

```text
out/example.org/2026-11-30_1425/
├── example.org.key.pem         # private key (mode 0600), not written with --key
├── example.org.csr.pem         # send this to your CA
├── example.org.crt.pem         # with --sign, format pem
└── example.org.fullchain.pem   # with --sign, format fullchain
```

With `--sign` (and always with `finish`), `--format` (repeatable or
comma-separated, default `pem,fullchain`) picks the certificate files:

| Format      | File                                                |
|-------------|-----------------------------------------------------|
| `pem`       | `.crt.pem`, plus `.chain.pem` if there is a chain   |
| `fullchain` | `.fullchain.pem`: certificate, then chain           |
| `combined`  | `.combined.pem`: key, certificate, chain (0600)     |
| `p12`       | `.p12`: PKCS#12 with key, certificate, chain (0600) |

`p12` needs a password from `$CERT_HELPER_P12_PASSWORD` or
`--password-file PATH` (a trailing newline is ignored; the file wins). It
is never a plain argument. The file is AES-encrypted, which very old
systems such as Windows Server 2016 cannot read. The friendly name is the
first domain. To get a Java keystore (JKS):

```shell
keytool -importkeystore -srckeystore example.org.p12 -srcstoretype PKCS12 -destkeystore example.org.jks -deststoretype JKS
```

`--key` accepts an unencrypted PEM key. Convert other keys with
`openssl pkey -in KEY -out key.pem`.

Set `CERT_HELPER_DEBUG=1` or pass `--debug` for verbose logging.

## Getting your certificate signed

1. Create a key and CSR:

   ```shell
   cert-helper request -d example.org -d www.example.org
   ```

2. Send `out/example.org/<time>/example.org.csr.pem` to your CA. Keep the
   `.key.pem` next to it; never send the key.
3. Your CA sends back a certificate, usually with one or more intermediate
   certificates, in one PEM file or several. Turn them into the files your
   server needs:

   ```shell
   cert-helper finish \
     --key out/example.org/<time>/example.org.key.pem \
     --cert issued.pem --chain intermediate.pem \
     --format fullchain,p12
   ```

`finish` picks the certificate that matches the key and refuses if none
does. It orders the intermediates from the certificate upwards, whatever
order they came in, and leaves out a self-signed root. A certificate that
is not part of the chain is an error. The output goes to a new directory
named after the certificate's common name (or its first DNS name if it has
none); the key is not copied there or changed.

## Non-goals

- Storing, backing up or rotating keys. Move keys to their destination and
  delete the local copy.
- Keeping track of issued or deployed certificates.
- Encrypted or DER private keys as `--key` input.
- A `latest` link to the newest run.
- Cleaning up old runs.

## Development

```shell
uv sync                     # creates .venv with dev tools
uv run pytest               # tests
uv run ruff check .         # lint
uv run ruff format .        # format
uv run pre-commit install   # run ruff on every commit
uv run cert-helper --help   # run from the checkout
```

GitHub Actions runs lint, tests on Ubuntu (Python 3.13–3.15), macOS and
Windows, and publishes `v*` tags to PyPI. GitLab CI runs lint,
tests (on the image's Python) and build, and publishes `v*` tags to a private
index; it is configured entirely through CI/CD variables, listed at the top of
`.gitlab-ci.yml`.

### Releasing

1. Bump the version: `uv version --bump minor` (or `patch`, `major`), and
   commit.
2. Tag it `vX.Y.Z`, matching the version: `git tag v0.4.0`.
3. Push the commit and the tag to GitHub.

The `Release` workflow checks that the tag matches the project version,
builds sdist and wheel, and publishes them to PyPI with Trusted Publishing
(no stored token).

One-time setup:

- On PyPI, add a trusted publisher (a "pending publisher" if the project
  does not exist yet): owner `Alveel`, repository `cert-helper`, workflow
  `release.yaml`, environment `pypi`.
- On GitHub, create the `pypi` environment. Under its deployment branches
  and tags, allow tags matching `v*`; a `main`-only rule blocks tag runs.

[cryptography]: https://cryptography.io/
[click]: https://click.palletsprojects.com/
[PyYAML]: https://pyyaml.org/
[uv]: https://docs.astral.sh/uv/
[pipx]: https://pipx.pypa.io/stable/
