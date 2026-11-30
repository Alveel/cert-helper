"""
Create private keys, certificate signing requests (CSR) and self-signed
certificates from the command line.
"""

from __future__ import annotations

import datetime
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

import click
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from yaml import YAMLError, safe_dump, safe_load

from cert_helper.chain import ChainError, build_chain, describe
from cert_helper.formats import (
    DEFAULT_FORMATS,
    FORMATS,
    PrivateKey,
    key_pem,
    write_formats,
    write_new,
)

APP_NAME = "cert-helper"
SETTINGS_ENV = "CERT_HELPER_SETTINGS"
OUTPUT_ENV = "CERT_HELPER_OUTPUT"
DEBUG_ENV = "CERT_HELPER_DEBUG"
P12_PASSWORD_ENV = "CERT_HELPER_P12_PASSWORD"
SETTINGS_FILE_NAME = "settings.yaml"
KEY_TYPES = ("ec", "rsa")
DEFAULT_KEY_TYPE = "ec"
DEFAULT_VALIDITY = 365
RSA_KEY_SIZE = 4096

Nameoid = dict[str, str | None]

logger = logging.getLogger("cert_helper")


class NameoidField(NamedTuple):
    oid: x509.ObjectIdentifier
    option: str  # `init` option name
    prompt: str  # `init` question
    help: str  # `init` option help


# Settings keys under `nameoid`, in the order they appear in the subject.
NAMEOID_FIELDS = {
    "COUNTRY_NAME": NameoidField(
        NameOID.COUNTRY_NAME,
        "country",
        "Country (2-letter code)",
        "Subject C (2 letters).",
    ),
    "STATE_OR_PROVINCE_NAME": NameoidField(
        NameOID.STATE_OR_PROVINCE_NAME, "state", "State or province", "Subject ST."
    ),
    "LOCALITY_NAME": NameoidField(
        NameOID.LOCALITY_NAME, "locality", "Locality (city)", "Subject L."
    ),
    "ORGANIZATION_NAME": NameoidField(
        NameOID.ORGANIZATION_NAME, "organization", "Organisation", "Subject O."
    ),
    "ORGANIZATIONAL_UNIT": NameoidField(
        NameOID.ORGANIZATIONAL_UNIT_NAME,
        "organizational-unit",
        "Organisational unit (internal CAs only)",
        "Subject OU.",
    ),
}

SETTINGS_HEADER = f"""\
# cert-helper settings: subject fields for every CSR and self-signed certificate.
# The common name (CN) is always the first domain. Redo with '{APP_NAME} init --force'.
"""

# One DNS label: alphanumerics and hyphens, not starting or ending with a hyphen.
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
# Top-level domain: letters, or an IDN in punycode (xn--...).
_TLD = r"([a-z]{2,63}|xn--[a-z0-9-]{1,59})"
DOMAIN_REGEX = re.compile(rf"^(\*\.)?({_LABEL}\.)+{_TLD}$")


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #


def user_settings_path() -> Path:
    """Per-user settings location, e.g. ~/.config/cert-helper/settings.yaml."""
    return Path(click.get_app_dir(APP_NAME)) / SETTINGS_FILE_NAME


def find_settings(explicit: Path | None = None) -> Path | None:
    """Return the settings file to use, in the order shown in ``--help``."""
    if explicit is not None:
        return explicit
    for candidate in (Path(SETTINGS_FILE_NAME), user_settings_path()):
        if candidate.is_file():
            return candidate
    return None


def write_settings(path: Path, nameoid: Nameoid) -> None:
    """Write ``nameoid`` to a settings file, replacing any existing one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    body = safe_dump({"nameoid": nameoid}, sort_keys=False, allow_unicode=True)
    path.write_text(SETTINGS_HEADER + body, encoding="utf-8")


def load_settings(explicit: Path | None = None) -> Nameoid:
    """Load and validate the ``nameoid`` mapping from the settings file."""
    path = find_settings(explicit)
    if path is None or not path.is_file():
        raise click.ClickException(
            f"No settings file at {path or user_settings_path()}. "
            f"Create one with '{APP_NAME} init'."
        )

    logger.debug("Loading settings from %s", path)
    try:
        data = safe_load(path.read_text(encoding="utf-8"))
    except YAMLError as err:
        raise click.ClickException(f"Cannot parse {path}: {err}") from err
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise click.ClickException(f"{path} must be a mapping.")
    unknown = sorted(map(str, set(data) - {"nameoid"}))
    if unknown:
        raise click.ClickException(
            f"Unknown setting(s) in {path}: {', '.join(unknown)}. Allowed: nameoid."
        )

    nameoid = data.get("nameoid")
    if nameoid is None:
        nameoid = {}
    if not isinstance(nameoid, dict):
        raise click.ClickException(f"'nameoid' in {path} must be a mapping.")
    unknown = sorted(map(str, set(nameoid) - set(NAMEOID_FIELDS)))
    if unknown:
        raise click.ClickException(
            f"Unknown nameoid field(s) in {path}: {', '.join(unknown)}. "
            f"Allowed: {', '.join(NAMEOID_FIELDS)}."
        )
    not_text = sorted(k for k, v in nameoid.items() if not isinstance(v, str | None))
    if not_text:
        raise click.ClickException(
            f"nameoid field(s) in {path} must be text: {', '.join(not_text)}. "
            'Quote the value, e.g. COUNTRY_NAME: "NO".'
        )
    return nameoid


# --------------------------------------------------------------------------- #
# Names and paths
# --------------------------------------------------------------------------- #


def normalise_domain(name: str) -> str:
    """Strip whitespace and lowercase a domain name."""
    return name.strip().lower()


def validate_dnsname(name: str) -> bool:
    """Return whether ``name`` is a valid (optionally wildcard) DNS name."""
    return len(name) <= 253 and DOMAIN_REGEX.match(name) is not None


def unique(names: list[str]) -> list[str]:
    """Drop repeated names, keeping the first occurrence."""
    return list(dict.fromkeys(names))


def build_subject(nameoid: Nameoid, common_name: str) -> x509.Name:
    """Build the x509 subject from the settings and the common name."""
    try:
        attributes = [
            x509.NameAttribute(spec.oid, nameoid[field])
            for field, spec in NAMEOID_FIELDS.items()
            if nameoid.get(field)
        ]
        attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    except ValueError as err:
        raise click.ClickException(f"Invalid subject: {err}") from err
    return x509.Name(attributes)


def safe_name(common_name: str) -> str:
    """File and directory name for a domain; '*' becomes 'wildcard'."""
    return common_name.replace("*", "wildcard")


def utc_stamp() -> str:
    """Current UTC time as a sortable, filename-safe stamp."""
    return datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")


def make_run_directory(output_dir: Path, name: str) -> Path:
    """Create and return ``output_dir/<name>/<UTC stamp>``."""
    path = output_dir / name / utc_stamp()
    try:
        path.mkdir(parents=True)
    except FileExistsError as err:
        raise click.ClickException(f"{path} already exists. Try again.") from err
    return path


# --------------------------------------------------------------------------- #
# Keys, CSRs and certificates
# --------------------------------------------------------------------------- #


def generate_key(key_type: str) -> PrivateKey:
    """Generate a new private key of the given type."""
    if key_type == "ec":
        return ec.generate_private_key(ec.SECP256R1())
    if key_type == "rsa":
        return rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    raise ValueError(f"Unknown key type {key_type!r}")


def load_key(path: Path) -> PrivateKey:
    """Load an unencrypted PEM EC or RSA private key."""
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (OSError, ValueError, TypeError) as err:
        raise click.ClickException(
            f"Cannot load {path} as an unencrypted PEM private key ({err}). "
            f"Convert it with: openssl pkey -in {path} -out key.pem"
        ) from err
    if not isinstance(key, PrivateKey):
        raise click.ClickException(f"{path} is not an EC or RSA private key.")
    logger.info("Using key %s", path)
    return key


def load_certificates(path: Path) -> list[x509.Certificate]:
    """Load one or more PEM certificates."""
    try:
        return x509.load_pem_x509_certificates(path.read_bytes())
    except (OSError, ValueError) as err:
        raise click.ClickException(
            f"Cannot load {path} as PEM certificate(s) ({err})."
        ) from err


def certificate_domain(cert: x509.Certificate) -> str:
    """The certificate's common name, else its first DNS name, validated."""
    names = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if not names:
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            names = san.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass
    if not names:
        raise click.ClickException("The certificate has no common name or DNS name.")
    domain = normalise_domain(str(names[0]))
    if not validate_dnsname(domain):
        raise click.ClickException(
            f"The certificate's name {names[0]!r} is not a valid domain name."
        )
    return domain


def _san(domains: list[str]) -> x509.SubjectAlternativeName:
    return x509.SubjectAlternativeName([x509.DNSName(d) for d in domains])


def build_csr(
    key: PrivateKey, subject: x509.Name, domains: list[str]
) -> x509.CertificateSigningRequest:
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(_san(domains), critical=False)
        .sign(key, hashes.SHA256())
    )


def build_certificate(
    key: PrivateKey, subject: x509.Name, domains: list[str], validity: int
) -> x509.Certificate:
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=validity))
        .add_extension(_san(domains), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )


def issue(
    *,
    output_dir: Path,
    nameoid: Nameoid,
    domains: list[str],
    key: PrivateKey,
    new_key: bool,
    validity: int | None,
    formats: tuple[str, ...] = DEFAULT_FORMATS,
    p12_password: bytes | None = None,
) -> None:
    """Write a CSR to a new run directory, plus the key if ``new_key``.

    With ``validity`` (days), also write a self-signed certificate in
    ``formats``. The CSR and certificate are also printed.
    """
    subject = build_subject(nameoid, domains[0])
    name = safe_name(domains[0])
    directory = make_run_directory(output_dir, name)

    if new_key:
        write_new(directory / f"{name}.key.pem", key_pem(key), mode=0o600)

    csr_pem = build_csr(key, subject, domains).public_bytes(serialization.Encoding.PEM)
    write_new(directory / f"{name}.csr.pem", csr_pem)
    click.echo(csr_pem.decode(), nl=False)

    if validity is not None:
        cert = build_certificate(key, subject, domains, validity)
        write_formats(
            directory,
            name,
            formats,
            key,
            cert,
            friendly_name=domains[0],
            password=p12_password,
        )
        click.echo(cert.public_bytes(serialization.Encoding.PEM).decode(), nl=False)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


@dataclass
class AppContext:
    settings_path: Path | None
    output_dir: Path


def configure_logging(debug: bool) -> None:
    logging.basicConfig(format="%(message)s", force=True)
    logger.setLevel(logging.DEBUG if debug else logging.INFO)


def _domains_or_fail(values: tuple[str, ...]) -> list[str]:
    invalid = [v for v in values if not validate_dnsname(normalise_domain(v))]
    if invalid:
        raise click.BadParameter(
            f"invalid domain name(s): {', '.join(invalid)}", param_hint="'--domain'"
        )
    return unique([normalise_domain(v) for v in values])


def _formats_or_fail(ctx, param, values: tuple[str, ...]) -> tuple[str, ...]:
    """Split comma-separated ``--format`` values and check each one."""
    formats = unique([f.strip() for v in values for f in v.split(",") if f.strip()])
    invalid = [f for f in formats if f not in FORMATS]
    if invalid or not formats:
        problem = f"unknown format(s): {', '.join(invalid)}" if invalid else "empty"
        raise click.BadParameter(
            f"{problem}. Choose from: {', '.join(FORMATS)}.",
            ctx,
            param,
        )
    return tuple(formats)


def _p12_password_or_fail(password_file: Path | None) -> bytes:
    """The p12 password from ``password_file``, else from the environment.

    One trailing newline (LF or CRLF) in the file is ignored. Missing or
    empty is an error.
    """
    if password_file is not None:
        password = password_file.read_bytes()
        if password.endswith(b"\n"):
            password = password[:-1].removesuffix(b"\r")
    else:
        password = os.environ.get(P12_PASSWORD_ENV, "").encode()
    if not password:
        raise click.UsageError(
            "Format p12 needs a non-empty password. "
            f"Set {P12_PASSWORD_ENV} or pass --password-file PATH."
        )
    return password


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.option(
    "--settings",
    "settings_path",
    type=click.Path(dir_okay=False, path_type=Path),
    envvar=SETTINGS_ENV,
    help=(
        f"Settings file. [env: {SETTINGS_ENV}; default: ./{SETTINGS_FILE_NAME}, "
        f"then {user_settings_path()}]"
    ),
)
@click.option(
    "--output-dir",
    "-o",
    type=click.Path(file_okay=False, path_type=Path),
    envvar=OUTPUT_ENV,
    default=Path("out"),
    show_default=True,
    help=f"Directory to write keys, CSRs and certificates to. [env: {OUTPUT_ENV}]",
)
@click.option(
    "--debug",
    is_flag=True,
    envvar=DEBUG_ENV,
    help=f"Verbose logging. [env: {DEBUG_ENV}]",
)
@click.version_option(package_name=APP_NAME)
@click.pass_context
def cli(ctx: click.Context, settings_path: Path | None, output_dir: Path, debug: bool):
    """Create private keys and CSRs, and turn issued certificates into server files.

    \b
    Workflow:
      0. cert-helper init                     once: save your organisation's details
      1. cert-helper request -d example.org   create a private key and CSR
      2. send the CSR to your CA
      3. cert-helper finish -k KEY -c CERT    write the certificate your CA sent
                                              in the formats your server needs

    Run 'cert-helper COMMAND --help' for details and examples.
    """
    configure_logging(debug)
    ctx.obj = AppContext(settings_path=settings_path, output_dir=output_dir)


class SubjectField(click.ParamType):
    """A subject field value; empty means leave it out."""

    name = "text"

    def __init__(self, field: str):
        self.oid = NAMEOID_FIELDS[field].oid

    def convert(self, value, param, ctx):
        value = value.strip()
        if value:
            try:
                x509.NameAttribute(self.oid, value)
            except ValueError as err:
                self.fail(str(err), param, ctx)
        return value


def prompt_subject() -> Nameoid:
    """Ask for each subject field; empty answers are returned as ''."""
    click.echo("Your organisation's details. Leave a field empty to omit it.", err=True)
    return {
        field: click.prompt(
            spec.prompt,
            type=SubjectField(field),
            default="",
            show_default=False,
            err=True,
        )
        for field, spec in NAMEOID_FIELDS.items()
    }


def _subject_options(func):
    for field, spec in reversed(NAMEOID_FIELDS.items()):
        func = click.option(
            f"--{spec.option}", field, type=SubjectField(field), help=spec.help
        )(func)
    return func


@cli.command()
@_subject_options
@click.option("--force", is_flag=True, help="Overwrite an existing settings file.")
@click.pass_obj
def init(app: AppContext, force: bool, **fields: str | None):
    """Save your organisation's details to the settings file.

    Asks for each subject field, or takes them as options without asking.
    Writes to --settings if given, otherwise to the per-user settings file.

    \b
    Examples:
      cert-helper init
      cert-helper init --country NL --organization "Foo Bar Ltd."
      cert-helper --settings team.yaml init --force
    """
    target = app.settings_path or user_settings_path()
    if target.exists() and not force:
        raise click.ClickException(
            f"Settings file {target} already exists. Use --force to overwrite it."
        )
    if all(v is None for v in fields.values()):
        fields = prompt_subject()
    write_settings(target, {k: v for k, v in fields.items() if v})
    click.echo(f"Saved {target}. Next: {APP_NAME} request -d DOMAIN", err=True)


@cli.command()
@click.option(
    "--domain",
    "-d",
    multiple=True,
    required=True,
    help="Domain to include. Repeat for more; the first is the common name.",
)
@click.option(
    "--key",
    "-k",
    "key_path",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Use this unencrypted PEM private key instead of creating a new one.",
)
@click.option(
    "--type",
    "-t",
    "key_type",
    type=click.Choice(KEY_TYPES),
    help=f"Type of new private key.  [default: {DEFAULT_KEY_TYPE}]",
)
@click.option(
    "--sign", "-s", is_flag=True, help="Also create a self-signed certificate."
)
@click.option(
    "--validity",
    "-v",
    type=click.IntRange(min=1),
    default=DEFAULT_VALIDITY,
    show_default=True,
    help="Self-signed certificate validity, in days.",
)
@click.option(
    "--format",
    "formats",
    multiple=True,
    default=[",".join(DEFAULT_FORMATS)],
    show_default=True,
    callback=_formats_or_fail,
    help="Certificate output format(s), repeatable or comma-separated; "
    "ignored without --sign.",
)
@click.option(
    "--password-file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help=f"File with the p12 password; overrides {P12_PASSWORD_ENV}. "
    "Ignored without --sign.",
)
@click.pass_obj
def request(
    app: AppContext,
    domain: tuple[str, ...],
    key_path: Path | None,
    key_type: str | None,
    sign: bool,
    validity: int,
    formats: tuple[str, ...],
    password_file: Path | None,
):
    """Create a private key and CSR to send to your CA.

    The first domain is the common name. Each run writes to a new directory
    OUTPUT_DIR/<domain>/<UTC time>/. With --sign, also create a self-signed
    certificate for testing, in each --format:

    \b
      pem        <name>.crt.pem (+ <name>.chain.pem if there is a chain)
      fullchain  <name>.fullchain.pem: certificate, then chain
      combined   <name>.combined.pem: key, certificate, chain; mode 0600
      p12        <name>.p12: key, certificate, chain; AES-encrypted, mode 0600

    p12 needs a password from $CERT_HELPER_P12_PASSWORD or --password-file.

    \b
    Examples:
      cert-helper request -d example.org -d www.example.org
      cert-helper request -d '*.example.org' -d example.org -t rsa
      cert-helper request -d example.org --sign -v 90
      cert-helper request -d example.org --sign --format pem,combined
      cert-helper request -d example.org --sign --format p12 --password-file pw.txt
      cert-helper request -d example.org --key path/to/example.org.key.pem
    """
    if key_path and key_type:
        raise click.UsageError("--type only applies to new keys, not --key.")
    password = (
        _p12_password_or_fail(password_file) if sign and "p12" in formats else None
    )
    domains = _domains_or_fail(domain)
    nameoid = load_settings(app.settings_path)
    key = load_key(key_path) if key_path else generate_key(key_type or DEFAULT_KEY_TYPE)
    issue(
        output_dir=app.output_dir,
        nameoid=nameoid,
        domains=domains,
        key=key,
        new_key=key_path is None,
        validity=validity if sign else None,
        formats=formats,
        p12_password=password,
    )


@cli.command()
@click.option(
    "--key",
    "-k",
    "key_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="The unencrypted PEM private key you made the CSR with.",
)
@click.option(
    "--cert",
    "-c",
    "cert_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="PEM certificate from your CA; may also contain the chain.",
)
@click.option(
    "--chain",
    "chain_paths",
    multiple=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="PEM intermediate certificate(s). Repeat for more files.",
)
@click.option(
    "--format",
    "formats",
    multiple=True,
    default=[",".join(DEFAULT_FORMATS)],
    show_default=True,
    callback=_formats_or_fail,
    help="Output format(s), repeatable or comma-separated.",
)
@click.option(
    "--password-file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help=f"File with the p12 password; overrides {P12_PASSWORD_ENV}.",
)
@click.pass_obj
def finish(
    app: AppContext,
    key_path: Path,
    cert_path: Path,
    chain_paths: tuple[Path, ...],
    formats: tuple[str, ...],
    password_file: Path | None,
):
    """Turn the certificate your CA sent into the files your server needs.

    The certificate is the one in --cert or --chain that matches --key; the
    others must form its chain, in any order. A self-signed root is left out.
    Each run writes to a new directory OUTPUT_DIR/<domain>/<UTC time>/, named
    after the certificate's common name (or first DNS name if it has none).
    The key is not copied there. Formats:

    \b
      pem        <name>.crt.pem (+ <name>.chain.pem if there is a chain)
      fullchain  <name>.fullchain.pem: certificate, then chain
      combined   <name>.combined.pem: key, certificate, chain; mode 0600
      p12        <name>.p12: key, certificate, chain; AES-encrypted, mode 0600

    p12 needs a password from $CERT_HELPER_P12_PASSWORD or --password-file.

    \b
    Examples:
      cert-helper finish --key path/to/example.org.key.pem --cert issued.pem
      cert-helper finish -k example.org.key.pem -c issued.pem --chain intermediate.pem
      cert-helper finish -k example.org.key.pem -c issued.pem --format fullchain,p12
    """
    password = _p12_password_or_fail(password_file) if "p12" in formats else None
    key = load_key(key_path)
    certs = [c for path in (cert_path, *chain_paths) for c in load_certificates(path)]
    try:
        chain = build_chain(key.public_key(), certs)
    except ChainError as err:
        raise click.ClickException(str(err)) from err
    if chain.root is not None:
        logger.info("Leaving out root certificate %s", describe(chain.root))
    domain = certificate_domain(chain.leaf)
    name = safe_name(domain)
    directory = make_run_directory(app.output_dir, name)
    write_formats(
        directory,
        name,
        formats,
        key,
        chain.leaf,
        chain.intermediates,
        friendly_name=domain,
        password=password,
    )


def _prompt_domain(text: str, required: bool) -> str:
    """Ask for a domain until it is valid; empty is allowed unless ``required``."""
    default = None if required else ""
    while True:
        value = normalise_domain(
            click.prompt(text, type=str, default=default, show_default=False, err=True)
        )
        if (not value and not required) or validate_dnsname(value):
            return value
        click.echo(f"{value} is not a valid domain name.", err=True)


def _prompt_key() -> PrivateKey | None:
    while path := click.prompt(
        "Existing key file (empty for a new key)",
        default="",
        show_default=False,
        err=True,
    ):
        try:
            return load_key(Path(path))
        except click.ClickException as err:
            click.echo(err.format_message(), err=True)
    return None


@cli.command()
@click.pass_obj
def interactive(app: AppContext):
    """Create a key and CSR by answering questions."""
    nameoid = load_settings(app.settings_path)

    domains = [_prompt_domain("Primary domain (common name)", required=True)]
    while extra := _prompt_domain("Additional domain (empty to finish)", False):
        domains.append(extra)

    key = _prompt_key()
    new_key = key is None
    if new_key:
        key_type = click.prompt(
            "Key type",
            type=click.Choice(KEY_TYPES),
            default=DEFAULT_KEY_TYPE,
            err=True,
        )
        key = generate_key(key_type)
    validity = None
    if click.confirm("Also create a self-signed certificate?", default=False, err=True):
        validity = click.prompt(
            "Validity in days",
            type=click.IntRange(min=1),
            default=DEFAULT_VALIDITY,
            err=True,
        )

    issue(
        output_dir=app.output_dir,
        nameoid=nameoid,
        domains=unique(domains),
        key=key,
        new_key=new_key,
        validity=validity,
    )
