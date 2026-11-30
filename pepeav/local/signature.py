"""Validación de la firma digital de ejecutables con Get-AuthenticodeSignature (solo Windows).

Windows valida la firma incrustada Y las firmas por catálogo (casi todo `C:\\Windows` va así),
con su propia cadena de confianza. El archivo NUNCA se ejecuta: Get-AuthenticodeSignature solo lo lee.
Las rutas viajan a PowerShell por la entrada estándar, en base64, sin pegarlas en ningún comando.
El nombre del firmante es un dato del certificado: solo se muestra si el sistema validó la firma.
"""

import base64
import json
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

# Estados normalizados
VALIDA = "valida"
SIN_FIRMA = "sin_firma"
ALTERADA = "alterada"  # tiene firma pero el archivo cambió después de firmarse
NO_CONFIABLE = "no_confiable"  # firma presente pero la cadena no llega a una raíz de confianza
NO_VERIFICADA = "no_verificada"  # no se pudo comprobar (sin PowerShell, tiempo agotado, formato no soportado)

_PS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$paths = @([Console]::In.ReadToEnd() -split "`r?`n" | Where-Object { $_.Trim() } |
    ForEach-Object { [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_.Trim())) })
$out = New-Object System.Collections.ArrayList
for ($i = 0; $i -lt $paths.Count; $i++) {
    $status = 'Error'; $type = ''; $subject = ''
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $paths[$i]
        $status = [string]$s.Status
        $type = [string]$s.SignatureType
        if ($s.SignerCertificate) { $subject = [string]$s.SignerCertificate.GetNameInfo('SimpleName', $false) }
    } catch { }
    [void]$out.Add([pscustomobject]@{ i = $i; status = $status; type = $type; signer = $subject })
}
ConvertTo-Json -InputObject @($out) -Compress
"""

_STATUS_MAP = {
    "Valid": VALIDA,
    "NotSigned": SIN_FIRMA,
    "HashMismatch": ALTERADA,
    "NotTrusted": NO_CONFIABLE,
    "UnknownError": NO_CONFIABLE,
}
_BATCH = 150


@dataclass(frozen=True)
class SignatureInfo:
    status: str
    kind: str = ""  # "incrustada" | "catalogo" | ""
    signer: str = ""  # solo si status == VALIDA
    raw_status: str = ""


def _powershell() -> str | None:
    root = os.environ.get("SystemRoot")
    if root:
        exe = Path(root) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        if exe.exists():
            return str(exe)
    return shutil.which("powershell")


def _to_info(row: dict) -> SignatureInfo:
    raw = str(row.get("status", ""))
    status = _STATUS_MAP.get(raw, NO_VERIFICADA)
    kind = {"Authenticode": "incrustada", "Catalog": "catalogo"}.get(str(row.get("type", "")), "")
    signer = str(row.get("signer", ""))[:80] if status == VALIDA else ""
    return SignatureInfo(status, kind, signer, raw)


def verify_signatures(paths: list[Path], timeout: int = 180) -> dict[Path, SignatureInfo]:
    """Valida las firmas de varios archivos con pocas llamadas a PowerShell. Nunca lanza excepciones."""
    unknown = SignatureInfo(NO_VERIFICADA)
    result = {p: unknown for p in paths}
    exe = _powershell()
    if not paths or exe is None:
        return result
    for start in range(0, len(paths), _BATCH):
        chunk = paths[start:start + _BATCH]
        # Una ruta por línea, cada una en base64 (UTF-8): sin ambigüedades de formato ni de codificación.
        lines = [base64.b64encode(str(p).encode("utf-8")).decode() for p in chunk]
        payload = "\n".join(lines).encode("ascii")
        try:
            proc = subprocess.run(
                [exe, "-NoProfile", "-NonInteractive", "-EncodedCommand",
                 base64.b64encode(_PS_SCRIPT.encode("utf-16-le")).decode()],
                input=payload, capture_output=True, timeout=timeout,
            )
            rows = json.loads(proc.stdout.decode("utf-8", errors="replace").strip() or "[]")
        except (subprocess.TimeoutExpired, OSError, ValueError):
            continue
        for row in rows if isinstance(rows, list) else []:
            try:
                result[chunk[int(row["i"])]] = _to_info(row)
            except (KeyError, ValueError, IndexError, TypeError):
                continue
    return result
