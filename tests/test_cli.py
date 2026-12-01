import datetime
import itertools
import re
import stat

import pytest
from click.testing import CliRunner
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from yaml import safe_load

from cert_helper import cli as cli_module
from cert_helper.cli import cli

SETTINGS = """\
nameoid:
  COUNTRY_NAME: NL
  ORGANIZATION_NAME: Example Org
"""


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Isolated working dir with a settings file and output dir."""
    monkeypatch.chdir(tmp_path)
    for var in (
        "CERT_HELPER_SETTINGS",
        "CERT_HELPER_OUTPUT",
        "CERT_HELPER_DEBUG",
        "CERT_HELPER_P12_PASSWORD",
    ):
        monkeypatch.delenv(var, raising=False)
    user_settings = tmp_path / "user" / "settings.yaml"
    monkeypatch.setattr(cli_module, "user_settings_path", lambda: user_settings)
    settings = tmp_path / "settings.yaml"
    settings.write_text(SETTINGS)
    return {
        "settings": settings,
        "user_settings": user_settings,
        "out": tmp_path / "out",
        "tmp": tmp_path,
    }


@pytest.fixture
def stamps(monkeypatch):
    """Distinct run directory names for runs within the same second."""
    count = itertools.count()
    monkeypatch.setattr(
        cli_module, "run_stamp", lambda: f"2026-01-01_00{next(count):02d}"
    )


def run(env, *args, input=None, settings_option=True):
    settings = ["--settings", str(env["settings"])] if settings_option else []
    runner = CliRunner()
    return runner.invoke(
        cli,
        [*settings, "--output-dir", str(env["out"]), *args],
        input=input,
        catch_exceptions=False,
    )


def run_dirs(env, stem):
    return sorted((env["out"] / stem).iterdir())


def files(directory):
    stem = directory.parent.name
    return [directory / f"{stem}.{kind}.pem" for kind in ("key", "csr", "crt")]


def load_csr(path):
    return x509.load_pem_x509_csr(path.read_bytes())


def sans(obj):
    ext = obj.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    return ext.value.get_values_for_type(x509.DNSName)


def test_request_writes_key_and_csr(env):
    result = run(env, "request", "-d", "example.org", "-d", "www.example.org")
    assert result.exit_code == 0, result.output

    [directory] = run_dirs(env, "example.org")
    key, csr, crt = files(directory)
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert not crt.exists()
    assert "BEGIN CERTIFICATE REQUEST" in result.stdout

    req = load_csr(csr)
    assert isinstance(req.public_key(), ec.EllipticCurvePublicKey)
    assert sans(req) == ["example.org", "www.example.org"]
    subject = req.subject
    assert subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == (
        "example.org"
    )
    assert subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value == (
        "Example Org"
    )
    assert not subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)


def pem_labels(path):
    return re.findall(r"-----BEGIN ([A-Z ]+)-----", path.read_text())


def names(directory):
    return sorted(p.name for p in directory.iterdir())


def test_sign_writes_pem_and_fullchain_by_default(env):
    result = run(env, "request", "-d", "example.org", "--sign")
    assert result.exit_code == 0, result.output

    [directory] = run_dirs(env, "example.org")
    assert names(directory) == [
        "example.org.crt.pem",
        "example.org.csr.pem",
        "example.org.fullchain.pem",
        "example.org.key.pem",
    ]
    crt = directory / "example.org.crt.pem"
    fullchain = directory / "example.org.fullchain.pem"
    assert fullchain.read_bytes() == crt.read_bytes()
    assert pem_labels(crt) == ["CERTIFICATE"]


def test_combined_format_is_owner_only_key_then_certificate(env):
    result = run(env, "request", "-d", "example.org", "--sign", "--format", "combined")
    assert result.exit_code == 0, result.output
    assert "PRIVATE KEY" not in result.stdout

    [directory] = run_dirs(env, "example.org")
    assert names(directory) == [
        "example.org.combined.pem",
        "example.org.csr.pem",
        "example.org.key.pem",
    ]
    combined = directory / "example.org.combined.pem"
    assert stat.S_IMODE(combined.stat().st_mode) == 0o600
    assert pem_labels(combined) == ["EC PRIVATE KEY", "CERTIFICATE"]

    data = combined.read_bytes()
    key = serialization.load_pem_private_key(data, password=None)
    cert = x509.load_pem_x509_certificate(data)
    stored = directory / "example.org.key.pem"
    assert (
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        == stored.read_bytes()
    )
    assert cert.public_key() == key.public_key()


def test_combined_format_with_key_option_contains_that_key(env):
    existing = env["tmp"] / "existing.pem"
    private = ec.generate_private_key(ec.SECP256R1())
    existing.write_bytes(
        private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    result = run(
        env, "request", "-d", "example.org", "--key", str(existing),
        "--sign", "--format", "combined",
    )  # fmt: skip
    assert result.exit_code == 0, result.output

    [directory] = run_dirs(env, "example.org")
    assert names(directory) == ["example.org.combined.pem", "example.org.csr.pem"]
    data = (directory / "example.org.combined.pem").read_bytes()
    key = serialization.load_pem_private_key(data, password=None)
    assert key.public_key() == private.public_key()


@pytest.mark.parametrize(
    "format_args",
    [
        ["--format", "pem,fullchain,combined"],
        ["--format", "pem", "--format", "fullchain", "--format", "combined"],
        ["--format", "combined, pem", "--format", "fullchain,pem"],
    ],
)
def test_all_formats(env, format_args):
    result = run(env, "request", "-d", "example.org", "--sign", *format_args)
    assert result.exit_code == 0, result.output

    [directory] = run_dirs(env, "example.org")
    assert names(directory) == [
        "example.org.combined.pem",
        "example.org.crt.pem",
        "example.org.csr.pem",
        "example.org.fullchain.pem",
        "example.org.key.pem",
    ]
    assert not list(directory.glob("*.chain.pem"))
    # Nothing is written outside the run directory.
    written = sorted(p for p in env["out"].rglob("*") if p.is_file())
    assert written == sorted(directory.iterdir())
    assert env["settings"].read_text() == SETTINGS


@pytest.mark.parametrize("value", ["pem,jks", "der", ""])
def test_unknown_format_is_usage_error(env, value):
    result = run(env, "request", "-d", "example.org", "--sign", "--format", value)
    assert result.exit_code == 2
    assert "pem, fullchain, combined, p12" in result.output
    assert not env["out"].exists()


PASSWORD = "correct horse battery staple "


def load_p12(directory, password):
    path = directory / f"{directory.parent.name}.p12"
    return pkcs12.load_pkcs12(path.read_bytes(), password.encode())


def test_p12_format_with_password_from_env(env, monkeypatch):
    monkeypatch.setenv("CERT_HELPER_P12_PASSWORD", PASSWORD)
    result = run(env, "request", "-d", "example.org", "--sign", "--format", "p12")
    assert result.exit_code == 0, result.output

    [directory] = run_dirs(env, "example.org")
    assert names(directory) == [
        "example.org.csr.pem",
        "example.org.key.pem",
        "example.org.p12",
    ]
    p12_path = directory / "example.org.p12"
    assert stat.S_IMODE(p12_path.stat().st_mode) == 0o600

    p12 = load_p12(directory, PASSWORD)
    stored = serialization.load_pem_private_key(
        (directory / "example.org.key.pem").read_bytes(), password=None
    )
    assert p12.key.public_key() == stored.public_key()
    assert p12.cert.certificate.public_key() == stored.public_key()
    assert p12.cert.friendly_name == b"example.org"
    assert p12.additional_certs == []


@pytest.mark.parametrize("newline", ["", "\n", "\r\n"])
def test_p12_password_file_ignores_trailing_newline(env, monkeypatch, newline):
    monkeypatch.setenv("CERT_HELPER_P12_PASSWORD", "from-env-loses")
    password_file = env["tmp"] / "pw.txt"
    password_file.write_bytes((PASSWORD + newline).encode())
    result = run(
        env, "request", "-d", "*.example.org", "--sign",
        "--format", "p12", "--password-file", str(password_file),
    )  # fmt: skip
    assert result.exit_code == 0, result.output

    [directory] = run_dirs(env, "wildcard.example.org")
    p12 = load_p12(directory, PASSWORD)
    assert p12.cert.friendly_name == b"*.example.org"


def test_p12_password_file_keeps_lone_carriage_return(env):
    password_file = env["tmp"] / "pw.txt"
    password_file.write_bytes((PASSWORD + "\r").encode())
    result = run(
        env, "request", "-d", "example.org", "--sign",
        "--format", "p12", "--password-file", str(password_file),
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    [directory] = run_dirs(env, "example.org")
    load_p12(directory, PASSWORD + "\r")


@pytest.mark.parametrize("env_value", [None, ""])
@pytest.mark.parametrize("file_content", [None, "", "\n"])
def test_p12_without_password_fails(env, monkeypatch, env_value, file_content):
    if env_value is not None:
        monkeypatch.setenv("CERT_HELPER_P12_PASSWORD", env_value)
    args = []
    if file_content is not None:
        password_file = env["tmp"] / "pw.txt"
        password_file.write_text(file_content)
        args = ["--password-file", str(password_file)]
    result = run(
        env, "request", "-d", "example.org", "--sign", "--format", "pem,p12", *args
    )
    assert result.exit_code != 0
    assert "CERT_HELPER_P12_PASSWORD" in result.output
    assert "--password-file" in result.output
    assert not env["out"].exists()


def test_p12_without_sign_needs_no_password(env):
    result = run(env, "request", "-d", "example.org", "--format", "p12")
    assert result.exit_code == 0, result.output
    [directory] = run_dirs(env, "example.org")
    assert names(directory) == ["example.org.csr.pem", "example.org.key.pem"]


def test_p12_password_is_not_an_argument(env):
    result = run(env, "request", "-d", "example.org", "--password", PASSWORD)
    assert result.exit_code == 2
    assert "No such option" in result.output


def test_format_without_sign_writes_no_certificate(env):
    result = run(env, "request", "-d", "example.org", "--format", "combined")
    assert result.exit_code == 0, result.output
    [directory] = run_dirs(env, "example.org")
    assert names(directory) == ["example.org.csr.pem", "example.org.key.pem"]


def test_request_help_documents_formats(env):
    result = run(env, "request", "--help")
    assert result.exit_code == 0
    assert "ignored without --sign" in result.output
    for line in (
        "pem        <name>.crt.pem",
        "fullchain  <name>.fullchain.pem",
        "combined   <name>.combined.pem",
        "p12        <name>.p12",
        "$CERT_HELPER_P12_PASSWORD or --password-file",
        "cert-helper request -d example.org --sign --format pem,combined\n",
    ):
        assert line in result.output


def test_wildcard_uses_safe_directory(env):
    result = run(env, "request", "-d", "*.example.org", "-d", "example.org")
    assert result.exit_code == 0, result.output
    [directory] = run_dirs(env, "wildcard.example.org")
    key, csr, _ = files(directory)
    assert key.exists()
    assert sans(load_csr(csr)) == ["*.example.org", "example.org"]


def test_self_signed_certificate_is_valid_now(env):
    result = run(env, "request", "-d", "example.org", "--sign", "--validity", "30")
    assert result.exit_code == 0, result.output

    [directory] = run_dirs(env, "example.org")
    _, _, crt = files(directory)
    cert = x509.load_pem_x509_certificate(crt.read_bytes())
    now = datetime.datetime.now(datetime.UTC)
    assert cert.not_valid_before_utc <= now < cert.not_valid_after_utc
    assert (cert.not_valid_after_utc - cert.not_valid_before_utc).days == 30
    assert sans(cert) == ["example.org"]
    assert cert.subject == cert.issuer


def test_run_directory_named_after_local_time_to_the_minute(env):
    before = datetime.datetime.now().replace(second=0, microsecond=0)
    run(env, "request", "-d", "example.org")
    after = datetime.datetime.now()

    [directory] = run_dirs(env, "example.org")
    stamp = datetime.datetime.strptime(directory.name, "%Y-%m-%d_%H%M")
    assert before <= stamp <= after


@pytest.mark.usefixtures("stamps")
def test_each_run_gets_new_directory_and_key(env):
    run(env, "request", "-d", "example.org")
    run(env, "request", "-d", "example.org")

    first, second = run_dirs(env, "example.org")
    assert files(first)[0].read_bytes() != files(second)[0].read_bytes()


def test_existing_run_directory_fails(env, monkeypatch):
    monkeypatch.setattr(cli_module, "run_stamp", lambda: "2026-01-01_0000")
    run(env, "request", "-d", "example.org")
    key, csr, _ = files(env["out"] / "example.org" / "2026-01-01_0000")
    before = key.read_bytes(), csr.read_bytes()

    result = run(env, "request", "-d", "example.org")
    assert result.exit_code == 1
    assert "already exists" in result.output
    assert "wait a minute" in result.output
    assert (key.read_bytes(), csr.read_bytes()) == before


@pytest.mark.usefixtures("stamps")
def test_key_option_reuses_key_with_new_settings(env):
    run(env, "request", "-d", "example.org", "-t", "rsa")
    [first] = run_dirs(env, "example.org")
    key, _, _ = files(first)

    env["settings"].write_text("nameoid:\n  ORGANIZATION_NAME: New Org\n")
    result = run(env, "request", "-d", "example.org", "--key", str(key), "--sign")
    assert result.exit_code == 0, result.output

    _, second = run_dirs(env, "example.org")
    new_key, csr, crt = files(second)
    assert not new_key.exists()
    pem = serialization.load_pem_private_key(key.read_bytes(), password=None)
    req = load_csr(csr)
    assert req.public_key() == pem.public_key()
    assert req.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value == (
        "New Org"
    )
    cert = x509.load_pem_x509_certificate(crt.read_bytes())
    assert cert.public_key() == pem.public_key()


def test_key_and_type_conflict(env):
    run(env, "request", "-d", "example.org")
    [directory] = run_dirs(env, "example.org")
    key, _, _ = files(directory)
    result = run(env, "request", "-d", "example.org", "--key", str(key), "-t", "ec")
    assert result.exit_code == 2
    assert "--type only applies to new keys" in result.output


def test_invalid_key_file(env):
    key = env["tmp"] / "bad.pem"
    key.write_text("garbage")
    result = run(env, "request", "-d", "example.org", "--key", str(key))
    assert result.exit_code == 1
    assert "openssl pkey" in result.output
    assert not env["out"].exists()


def test_rsa_key(env):
    result = run(env, "request", "-d", "example.org", "-t", "rsa")
    assert result.exit_code == 0, result.output
    [directory] = run_dirs(env, "example.org")
    _, csr, _ = files(directory)
    assert isinstance(load_csr(csr).public_key(), rsa.RSAPublicKey)


def test_common_name_too_long(env):
    domain = "a" * 60 + ".example.org"
    result = run(env, "request", "-d", domain)
    assert result.exit_code == 1
    assert "Invalid subject" in result.output
    assert not env["out"].exists()


def test_punycode_domain(env):
    result = run(env, "request", "-d", "xn--80ak6aa92e.xn--p1ai")
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize("domain", ["'example.org'", "localhost", "-a.example.org"])
def test_invalid_domain_value(env, domain):
    result = run(env, "request", "-d", domain)
    assert result.exit_code == 2
    assert "invalid domain" in result.output


def test_invalid_domain_is_rejected(env):
    result = run(env, "request", "-d", "example.org", "-d", "not a domain")
    assert result.exit_code == 2
    assert "invalid domain" in result.output
    assert not env["out"].exists()


def test_unknown_settings_field(env):
    env["settings"].write_text("nameoid:\n  COMMON_NAME: nope\n")
    result = run(env, "request", "-d", "example.org")
    assert result.exit_code == 1
    assert "Unknown nameoid field" in result.output


def test_missing_settings_fails(env):
    env["settings"].unlink()
    result = run(env, "request", "-d", "example.org")
    assert result.exit_code == 1
    assert "cert-helper init" in result.output
    assert not env["settings"].exists()
    assert not env["out"].exists()


def test_request_without_any_settings_file_fails(env):
    env["settings"].unlink()
    result = run(env, "request", "-d", "example.org", settings_option=False)
    assert result.exit_code == 1
    assert "cert-helper init" in result.output
    assert str(env["user_settings"]) in result.output
    assert not env["out"].exists()
    assert not env["user_settings"].exists()


def test_create_command_is_gone(env):
    result = run(env, "create", "-d", "example.org")
    assert result.exit_code == 2
    assert not env["out"].exists()


@pytest.mark.parametrize(
    "content, message",
    [
        ("- a\n", "must be a mapping"),
        ("[]\n", "must be a mapping"),
        ("false\n", "must be a mapping"),
        ("0\n", "must be a mapping"),
        ("nameoid: [a]\n", "must be a mapping"),
        ("nameoid: []\n", "must be a mapping"),
        ("nameoid: false\n", "must be a mapping"),
        ("nameoids: {}\n", "Unknown setting"),
        ("nameoid:\n  COUNTRY_NAME: NO\n", "must be text"),
        ("nameoid:\n  COUNTRY_NAME: NLD\n", "Invalid subject"),
    ],
)
def test_invalid_settings(env, content, message):
    env["settings"].write_text(content)
    result = run(env, "request", "-d", "example.org")
    assert result.exit_code == 1
    assert message in result.output


def test_init_with_flags_writes_settings_without_prompting(env):
    env["settings"] = env["tmp"] / "new" / "settings.yaml"
    result = run(env, "init", "--country", "NL", "--organization", "Foo Bar Ltd.")
    assert result.exit_code == 0, result.output
    assert "?" not in result.output
    assert safe_load(env["settings"].read_text()) == {
        "nameoid": {"COUNTRY_NAME": "NL", "ORGANIZATION_NAME": "Foo Bar Ltd."}
    }

    result = run(env, "request", "-d", "example.org")
    assert result.exit_code == 0, result.output
    [directory] = run_dirs(env, "example.org")
    subject = load_csr(files(directory)[1]).subject
    assert subject.rfc4514_string() == "CN=example.org,O=Foo Bar Ltd.,C=NL"


def test_init_prompts_and_matches_flags(env):
    prompted = env["tmp"] / "prompted.yaml"
    env["settings"] = prompted
    answers = ["NLD", "NL", "Zuid-Holland", "", "Foo Bär Ltd.", ""]
    result = run(env, "init", input="\n".join(answers) + "\n")
    assert result.exit_code == 0, result.output
    assert "Country" in result.output
    assert "length must be >= 2 and <= 2" in result.output
    assert safe_load(prompted.read_text()) == {
        "nameoid": {
            "COUNTRY_NAME": "NL",
            "STATE_OR_PROVINCE_NAME": "Zuid-Holland",
            "ORGANIZATION_NAME": "Foo Bär Ltd.",
        }
    }

    flagged = env["tmp"] / "flagged.yaml"
    env["settings"] = flagged
    result = run(
        env,
        "init",
        "--country", "NL",
        "--state", "Zuid-Holland",
        "--organization", "Foo Bär Ltd.",
    )  # fmt: skip
    assert result.exit_code == 0, result.output
    assert flagged.read_bytes() == prompted.read_bytes()


def test_init_refuses_to_overwrite_before_prompting(env):
    result = run(env, "init")
    assert result.exit_code == 1
    assert "--force" in result.output
    assert "Country" not in result.output
    assert env["settings"].read_text() == SETTINGS

    result = run(env, "init", "--force", input="BE\n\n\n\n\n")
    assert result.exit_code == 0, result.output
    assert safe_load(env["settings"].read_text()) == {"nameoid": {"COUNTRY_NAME": "BE"}}


def test_init_invalid_flag_writes_nothing(env):
    env["settings"] = env["tmp"] / "new.yaml"
    result = run(env, "init", "--country", "NLD", "--organization", "Foo")
    assert result.exit_code == 2
    assert "--country" in result.output
    assert not env["settings"].exists()


def test_init_defaults_to_user_settings(env):
    result = run(env, "init", "--organization", "Foo", settings_option=False)
    assert result.exit_code == 0, result.output
    assert safe_load(env["user_settings"].read_text()) == {
        "nameoid": {"ORGANIZATION_NAME": "Foo"}
    }
    assert env["settings"].read_text() == SETTINGS


def test_init_quotes_values_yaml_would_retype(env):
    env["settings"] = env["tmp"] / "new.yaml"
    result = run(env, "init", "--country", "NO", "--locality", "123")
    assert result.exit_code == 0, result.output

    result = run(env, "request", "-d", "example.org")
    assert result.exit_code == 0, result.output
    [directory] = run_dirs(env, "example.org")
    subject = load_csr(files(directory)[1]).subject
    assert subject.rfc4514_string() == "CN=example.org,L=123,C=NO"


def test_top_level_help_shows_workflow(env):
    result = run(env, "--help")
    assert result.exit_code == 0
    assert "cert-helper init" in result.output
    assert "cert-helper request -d example.org" in result.output
    assert "send the CSR to your CA" in result.output
    assert "cert-helper finish -k KEY -c CERT" in result.output
    assert "without a command for a guided wizard" in result.output


@pytest.mark.parametrize(
    "command, example",
    [
        ("request", "cert-helper request -d example.org -d www.example.org\n"),
        (
            "finish",
            "cert-helper finish --key path/to/example.org.key.pem --cert issued.pem\n",
        ),
        ("init", 'cert-helper init --country NL --organization "Foo Bar Ltd."\n'),
    ],
)
def test_command_help_has_examples(env, command, example):
    result = run(env, command, "--help")
    assert result.exit_code == 0
    assert "Examples:" in result.output
    assert example in result.output


def test_settings_found_in_working_directory(env):
    runner = CliRunner()
    result = runner.invoke(
        cli, ["--output-dir", str(env["out"]), "request", "-d", "example.org"]
    )
    assert result.exit_code == 0, result.output


# --------------------------------------------------------------------------- #
# Wizard: `cert-helper` without a command
# --------------------------------------------------------------------------- #


def test_no_command_without_terminal_prints_help_and_fails(env):
    result = run(env)
    assert result.exit_code != 0
    assert "Usage:" in result.output
    assert "cert-helper request -d example.org" in result.output
    assert not env["out"].exists()


def test_interactive_command_is_gone(env):
    result = run(env, "interactive")
    assert result.exit_code != 0
    assert "No such command 'interactive'" in result.output


def wizard(env, monkeypatch, answers, settings_option=True):
    monkeypatch.setattr(cli_module, "stdin_is_terminal", lambda: True)
    return run(env, input="\n".join(answers) + "\n", settings_option=settings_option)


def test_wizard_request_new_key_self_signed_p12(env, monkeypatch):
    answers = [
        "4",  # not a choice, asked again
        "1",  # request
        "''",  # not a domain, asked again
        "Example.ORG",  # primary domain, normalised to lowercase
        "www.example.org, bad domain",  # rejected, asked again
        "www.example.org, example.org",
        "",  # new key
        "rsa",
        "y",  # self-signed
        "10",
        "5",  # unknown format number, asked again
        "1,4",  # pem, p12
        "secret",
        "other",  # mismatch, asked again
        "secret",
        "secret",
    ]
    result = wizard(env, monkeypatch, answers)
    assert result.exit_code == 0, result.output
    assert "not a valid domain name" in result.output
    assert "send" in result.output and "pick Finish" in result.output
    assert "secret" not in result.output  # password not echoed

    [directory] = run_dirs(env, "example.org")
    assert names(directory) == [
        "example.org.crt.pem",
        "example.org.csr.pem",
        "example.org.key.pem",
        "example.org.p12",
    ]
    csr = load_csr(directory / "example.org.csr.pem")
    assert isinstance(csr.public_key(), rsa.RSAPublicKey)
    assert sans(csr) == ["example.org", "www.example.org"]
    crt = x509.load_pem_x509_certificate(
        (directory / "example.org.crt.pem").read_bytes()
    )
    assert crt.not_valid_after_utc - crt.not_valid_before_utc == datetime.timedelta(
        days=10
    )
    assert load_p12(directory, "secret").cert.certificate == crt


def test_wizard_first_run_asks_init_questions(env, monkeypatch):
    env["settings"].unlink()
    init_answers = ["BE", "", "Gent", "Org", ""]
    answers = ["1", *init_answers, "example.org", "", "", "", "n"]
    result = wizard(env, monkeypatch, answers, settings_option=False)
    assert result.exit_code == 0, result.output
    assert safe_load(env["user_settings"].read_text()) == {
        "nameoid": {
            "COUNTRY_NAME": "BE",
            "LOCALITY_NAME": "Gent",
            "ORGANIZATION_NAME": "Org",
        }
    }
    [directory] = run_dirs(env, "example.org")
    subject = load_csr(directory / "example.org.csr.pem").subject
    assert subject.rfc4514_string() == "CN=example.org,O=Org,L=Gent,C=BE"


def test_wizard_help_prints_help_without_init_questions(env, monkeypatch):
    env["settings"].unlink()
    result = wizard(env, monkeypatch, ["3"], settings_option=False)
    assert result.exit_code == 0, result.output
    assert "Usage:" in result.output
    assert "cert-helper request -d example.org" in result.output
    assert "Country" not in result.output
    assert not env["user_settings"].exists()
    assert not env["out"].exists()


def test_wizard_with_settings_skips_init_questions(env, monkeypatch):
    result = wizard(env, monkeypatch, ["1", "example.org", "", "", "", "n"])
    assert result.exit_code == 0, result.output
    assert "Country" not in result.output
    assert not env["user_settings"].exists()


def test_wizard_request_existing_key(env, monkeypatch):
    key = env["tmp"] / "existing.pem"
    key.write_bytes(
        ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    answers = ["1", "example.org", "", "missing.pem", str(key), "n"]
    result = wizard(env, monkeypatch, answers)
    assert result.exit_code == 0, result.output

    [directory] = run_dirs(env, "example.org")
    assert names(directory) == ["example.org.csr.pem"]
    pem = serialization.load_pem_private_key(key.read_bytes(), password=None)
    assert load_csr(directory / "example.org.csr.pem").public_key() == pem.public_key()


# --------------------------------------------------------------------------- #
# finish: a throwaway CA, root -> intermediate 1 -> intermediate 2, issues the leaf
# --------------------------------------------------------------------------- #


def make_cert(cn, public_key, issuer_cn, signing_key, *, ca=False, sans=()):
    now = datetime.datetime.now(datetime.UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else [])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False,
        )
    return builder.sign(signing_key, hashes.SHA256())


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def to_pem(*certs):
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def write_pem(env, filename, *certs):
    path = env["tmp"] / filename
    path.write_bytes(to_pem(*certs))
    return path


def snapshot(env):
    return {p: p.read_bytes() for p in env["out"].rglob("*") if p.is_file()}


class CA:
    """A root -> int1 -> int2 chain that issues ``leaf`` for a key from ``request``."""

    def __init__(self, env):
        result = run(env, "request", "-d", "example.org", "-d", "www.example.org")
        assert result.exit_code == 0, result.output
        [directory] = run_dirs(env, "example.org")
        self.request_dir = directory
        self.key_path = directory / "example.org.key.pem"
        self.key = serialization.load_pem_private_key(
            self.key_path.read_bytes(), password=None
        )
        self.root_key, self.int1_key, self.int2_key = new_key(), new_key(), new_key()
        self.root = make_cert(
            "Test Root", self.root_key.public_key(), "Test Root", self.root_key, ca=True
        )
        self.int1 = make_cert(
            "Test Int 1",
            self.int1_key.public_key(),
            "Test Root",
            self.root_key,
            ca=True,
        )
        self.int2 = make_cert(
            "Test Int 2",
            self.int2_key.public_key(),
            "Test Int 1",
            self.int1_key,
            ca=True,
        )
        self.leaf = self.issue("example.org", self.key.public_key())

    def issue(self, cn, public_key, sans=("example.org", "www.example.org")):
        return make_cert(cn, public_key, "Test Int 2", self.int2_key, sans=sans)


@pytest.fixture
def ca(env, stamps):
    return CA(env)


def run_finish(env, ca, *args):
    return run(env, "finish", "--key", str(ca.key_path), *args)


def finish_dir(env, ca):
    """The run directory ``finish`` wrote (the one that isn't ``request``'s)."""
    [directory] = [d for d in run_dirs(env, "example.org") if d != ca.request_dir]
    return directory


def certs_in(path):
    return x509.load_pem_x509_certificates(path.read_bytes())


def test_finish_single_pem_with_leaf_and_chain(env, ca):
    key_bytes = ca.key_path.read_bytes()
    cert = write_pem(env, "issued.pem", ca.leaf, ca.int2, ca.int1, ca.root)
    result = run_finish(env, ca, "--cert", str(cert))
    assert result.exit_code == 0, result.output
    assert "Test Root" in result.output  # note about the left-out root

    directory = finish_dir(env, ca)
    assert names(directory) == [
        "example.org.chain.pem",
        "example.org.crt.pem",
        "example.org.fullchain.pem",
    ]
    assert certs_in(directory / "example.org.crt.pem") == [ca.leaf]
    assert certs_in(directory / "example.org.chain.pem") == [ca.int2, ca.int1]
    assert certs_in(directory / "example.org.fullchain.pem") == [
        ca.leaf,
        ca.int2,
        ca.int1,
    ]
    assert ca.key_path.read_bytes() == key_bytes


@pytest.mark.parametrize(
    "layout",
    ["separate", "shuffled", "duplicated", "leaf in --chain"],
)
def test_finish_orders_chain_from_any_input(env, ca, layout):
    if layout == "separate":
        args = ["--cert", write_pem(env, "leaf.pem", ca.leaf)]
        args += ["--chain", write_pem(env, "int1.pem", ca.int1)]
        args += ["--chain", write_pem(env, "root.pem", ca.root)]
        args += ["--chain", write_pem(env, "int2.pem", ca.int2)]
    elif layout == "shuffled":
        args = ["--cert", write_pem(env, "all.pem", ca.root, ca.int1, ca.leaf, ca.int2)]
    elif layout == "duplicated":
        args = ["--cert", write_pem(env, "issued.pem", ca.leaf, ca.int2)]
        args += ["--chain", write_pem(env, "chain.pem", ca.int1, ca.int2)]
    else:
        args = ["--cert", write_pem(env, "chain.pem", ca.int2, ca.int1)]
        args += ["--chain", write_pem(env, "leaf.pem", ca.leaf)]
    result = run_finish(env, ca, *map(str, args), "--format", "fullchain")
    assert result.exit_code == 0, result.output

    directory = finish_dir(env, ca)
    assert names(directory) == ["example.org.fullchain.pem"]
    assert certs_in(directory / "example.org.fullchain.pem") == [
        ca.leaf,
        ca.int2,
        ca.int1,
    ]


def test_finish_combined_and_p12_include_key_and_chain(env, ca, monkeypatch):
    monkeypatch.setenv("CERT_HELPER_P12_PASSWORD", PASSWORD)
    cert = write_pem(env, "issued.pem", ca.leaf, ca.int1, ca.int2)
    result = run_finish(env, ca, "--cert", str(cert), "--format", "combined,p12")
    assert result.exit_code == 0, result.output

    directory = finish_dir(env, ca)
    assert names(directory) == ["example.org.combined.pem", "example.org.p12"]
    combined = directory / "example.org.combined.pem"
    assert stat.S_IMODE(combined.stat().st_mode) == 0o600
    assert combined.read_bytes() == ca.key_path.read_bytes() + to_pem(
        ca.leaf, ca.int2, ca.int1
    )

    p12 = load_p12(directory, PASSWORD)
    assert p12.cert.certificate == ca.leaf
    assert p12.cert.friendly_name == b"example.org"
    assert [c.certificate for c in p12.additional_certs] == [ca.int2, ca.int1]


def test_finish_p12_without_password_writes_nothing(env, ca):
    before = snapshot(env)
    cert = write_pem(env, "issued.pem", ca.leaf, ca.int2, ca.int1)
    result = run_finish(env, ca, "--cert", str(cert), "--format", "p12")
    assert result.exit_code != 0
    assert "CERT_HELPER_P12_PASSWORD" in result.output
    assert snapshot(env) == before


def test_finish_certificate_not_matching_key_writes_nothing(env, ca):
    before = snapshot(env)
    other = ca.issue("example.org", new_key().public_key())
    cert = write_pem(env, "issued.pem", other, ca.int2, ca.int1)
    result = run_finish(env, ca, "--cert", str(cert))
    assert result.exit_code == 1
    assert "No certificate matches the private key" in result.output
    assert snapshot(env) == before


def test_finish_unrelated_certificate_is_an_error(env, ca):
    before = snapshot(env)
    stranger_key = new_key()
    stranger = make_cert(
        "Stranger CA", stranger_key.public_key(), "Stranger CA", stranger_key, ca=True
    )
    cert = write_pem(env, "issued.pem", ca.leaf, ca.int2, ca.int1)
    extra = write_pem(env, "extra.pem", stranger)
    result = run_finish(env, ca, "--cert", str(cert), "--chain", str(extra))
    assert result.exit_code == 1
    assert "Not part of the certificate's chain: CN=Stranger CA" in result.output
    assert snapshot(env) == before


def test_finish_root_without_its_intermediates_is_an_error(env, ca):
    cert = write_pem(env, "issued.pem", ca.leaf, ca.root)
    result = run_finish(env, ca, "--cert", str(cert))
    assert result.exit_code == 1
    assert "CN=Test Root" in result.output


def test_finish_accepts_self_signed_certificate(env, stamps):
    assert run(env, "request", "-d", "example.org", "--sign").exit_code == 0
    [request_dir] = run_dirs(env, "example.org")
    key = request_dir / "example.org.key.pem"
    crt = request_dir / "example.org.crt.pem"
    result = run(env, "finish", "--key", str(key), "--cert", str(crt))
    assert result.exit_code == 0, result.output

    [directory] = [d for d in run_dirs(env, "example.org") if d != request_dir]
    assert names(directory) == ["example.org.crt.pem", "example.org.fullchain.pem"]
    assert (directory / "example.org.crt.pem").read_bytes() == crt.read_bytes()


def test_finish_each_run_gets_new_directory(env, ca):
    cert = write_pem(env, "issued.pem", ca.leaf, ca.int2, ca.int1)
    for _ in range(2):
        assert run_finish(env, ca, "--cert", str(cert)).exit_code == 0
    assert len(run_dirs(env, "example.org")) == 3


def test_finish_names_directory_after_dns_name_without_common_name(env, ca):
    leaf = ca.issue("", ca.key.public_key(), sans=["*.example.org", "example.org"])
    cert = write_pem(env, "issued.pem", leaf, ca.int2, ca.int1)
    result = run_finish(env, ca, "--cert", str(cert), "--format", "fullchain")
    assert result.exit_code == 0, result.output
    [directory] = run_dirs(env, "wildcard.example.org")
    assert names(directory) == ["wildcard.example.org.fullchain.pem"]


def test_finish_refuses_common_name_that_is_not_a_domain(env, ca):
    before = snapshot(env)
    leaf = ca.issue("../../evil", ca.key.public_key())
    cert = write_pem(env, "issued.pem", leaf, ca.int2, ca.int1)
    result = run_finish(env, ca, "--cert", str(cert))
    assert result.exit_code == 1
    assert "not a valid domain name" in result.output
    assert snapshot(env) == before


@pytest.mark.parametrize("content", [b"", b"not a certificate\n"])
def test_finish_rejects_non_pem_certificate(env, ca, content):
    cert = env["tmp"] / "issued.pem"
    cert.write_bytes(content)
    result = run_finish(env, ca, "--cert", str(cert))
    assert result.exit_code == 1
    assert "as PEM certificate(s)" in result.output


# --------------------------------------------------------------------------- #
# Wizard: finish, and wizard vs. flags
# --------------------------------------------------------------------------- #


def test_wizard_finish_offers_keys_newest_first(env, ca, monkeypatch):
    result = run(env, "request", "-d", "other.org")
    assert result.exit_code == 0, result.output
    [other_key] = (env["out"] / "other.org").glob("*/other.org.key.pem")
    cert = write_pem(env, "issued.pem", ca.leaf)
    chain = write_pem(env, "chain.pem", ca.int1, ca.int2)
    bad = write_pem(env, "bad.pem")  # no certificates in it
    answers = [
        "2",  # finish
        "3",  # not in the list, asked again
        "2",  # example.org's key, the older run
        "missing.pem",  # asked again
        str(bad),  # asked again
        str(cert),
        f"{chain}, missing.pem",  # asked again
        str(chain),
        "fullchain,9",  # unknown format number, asked again
        "fullchain,combined",
    ]
    result = wizard(env, monkeypatch, answers)
    assert result.exit_code == 0, result.output
    assert result.output.index(str(other_key)) < result.output.index(str(ca.key_path))

    directory = finish_dir(env, ca)
    assert names(directory) == [
        "example.org.combined.pem",
        "example.org.fullchain.pem",
    ]
    assert certs_in(directory / "example.org.fullchain.pem") == [
        ca.leaf,
        ca.int2,
        ca.int1,
    ]
    assert str(directory) in result.output


def contents(directory):
    return {p.name: p.read_bytes() for p in directory.iterdir()}


def test_wizard_request_matches_flags(env, stamps, monkeypatch):
    # RSA PKCS#1 v1.5 signatures are deterministic, so the CSRs are identical.
    key = env["tmp"] / "rsa.pem"
    key.write_bytes(
        rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    flags = run(
        env, "request", "-d", "example.org", "-d", "www.example.org", "-k", str(key)
    )
    assert flags.exit_code == 0, flags.output
    answers = ["1", "example.org", "www.example.org", str(key), "n"]
    result = wizard(env, monkeypatch, answers)
    assert result.exit_code == 0, result.output

    by_flags, by_wizard = run_dirs(env, "example.org")
    assert contents(by_wizard) == contents(by_flags)


def test_wizard_self_signed_matches_flags(env, stamps, monkeypatch):
    # Serial numbers and signatures differ, so compare what the files hold.
    flags = run(
        env, "request", "-d", "example.org", "--sign", "-v", "30", "--format", "pem"
    )
    assert flags.exit_code == 0, flags.output
    answers = ["1", "example.org", "", "", "", "y", "30", "pem"]
    result = wizard(env, monkeypatch, answers)
    assert result.exit_code == 0, result.output

    by_flags, by_wizard = run_dirs(env, "example.org")
    assert names(by_wizard) == names(by_flags)
    flag_crt, wizard_crt = (
        x509.load_pem_x509_certificate((d / "example.org.crt.pem").read_bytes())
        for d in (by_flags, by_wizard)
    )
    assert wizard_crt.subject == flag_crt.subject
    assert sans(wizard_crt) == sans(flag_crt)
    assert (
        wizard_crt.not_valid_after_utc - wizard_crt.not_valid_before_utc
        == flag_crt.not_valid_after_utc - flag_crt.not_valid_before_utc
    )


def test_wizard_finish_matches_flags(env, ca, monkeypatch):
    monkeypatch.setenv("CERT_HELPER_P12_PASSWORD", "pw")
    cert = write_pem(env, "issued.pem", ca.leaf)
    chain = write_pem(env, "chain.pem", ca.int1, ca.int2)
    flags = run_finish(
        env,
        ca,
        "--cert",
        str(cert),
        "--chain",
        str(chain),
        "--format",
        "pem,fullchain,combined,p12",
    )
    assert flags.exit_code == 0, flags.output
    answers = ["2", "1", str(cert), str(chain), "1,2,3,4", "pw", "pw"]
    result = wizard(env, monkeypatch, answers)
    assert result.exit_code == 0, result.output

    _, by_flags, by_wizard = run_dirs(env, "example.org")
    flag_files, wizard_files = contents(by_flags), contents(by_wizard)
    # p12 is encrypted with a random salt; compare what it holds.
    flag_p12, wizard_p12 = load_p12(by_flags, "pw"), load_p12(by_wizard, "pw")
    assert wizard_p12.cert == flag_p12.cert
    assert wizard_p12.additional_certs == flag_p12.additional_certs
    assert key_pem_of(wizard_p12) == key_pem_of(flag_p12)
    del flag_files["example.org.p12"], wizard_files["example.org.p12"]
    assert wizard_files == flag_files


def key_pem_of(p12):
    return p12.key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def test_wizard_finish_takes_key_path_and_p12(env, ca, monkeypatch):
    cert = write_pem(env, "issued.pem", ca.leaf, ca.int2, ca.int1)
    answers = ["2", "nope.pem", str(ca.key_path), str(cert), "", "4", "pw", "pw"]
    result = wizard(env, monkeypatch, answers)
    assert result.exit_code == 0, result.output
    p12 = load_p12(finish_dir(env, ca), "pw")
    assert p12.cert.certificate == ca.leaf
    assert [c.certificate for c in p12.additional_certs] == [ca.int2, ca.int1]


def test_wizard_finish_asks_again_for_certificate_not_matching_key(
    env, ca, monkeypatch
):
    other = write_pem(env, "other.pem", ca.issue("example.org", new_key().public_key()))
    cert = write_pem(env, "issued.pem", ca.leaf)
    answers = ["2", "1", str(other), "", "1", str(cert), "", ""]
    result = wizard(env, monkeypatch, answers)
    assert result.exit_code == 0, result.output
    assert "No certificate matches the private key." in result.output
    assert certs_in(finish_dir(env, ca) / "example.org.crt.pem") == [ca.leaf]
