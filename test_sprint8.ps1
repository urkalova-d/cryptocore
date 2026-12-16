# ======================================================================
# Проверка CryptoCore, спринт 8 (доработка, документация, тесты).
# Запуск:                  .\test_sprint8.ps1
# С покрытием кода:        .\test_sprint8.ps1 -Coverage
# С бенчмарками (TEST-5):  .\test_sprint8.ps1 -Bench
# Файл сохранён в UTF-8 с BOM (нужно для Windows PowerShell 5.1);
# выводимые строки написаны латиницей, чтобы не зависеть от кодовой страницы.
# ======================================================================
param([switch]$Coverage, [switch]$Bench)

$script:failed = 0
$key = "00112233445566778899aabbccddeeff"
$work = "_s8"

function Check($name, $condition) {
    # единая точка учёта результатов: печатает OK/FAIL и считает провалы
    if ($condition) {
        Write-Host "OK: $name" -ForegroundColor Green
    } else {
        Write-Host "FAIL: $name" -ForegroundColor Red
        $script:failed = $script:failed + 1
    }
}

function Invoke-Cc($argLine, $outFile) {
    # stdout и stderr вместе пишем в файл, возвращаем код завершения
    cmd /c "python -m src.main $argLine > $outFile 2>&1"
    return $LASTEXITCODE
}

function Get-Out($path) {
    return (Get-Content $path -Raw)
}

if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Path $work | Out-Null
Set-Content -Path "$work\plain.txt" -Value "Hello, CryptoCore sprint 8" -Encoding ASCII

Write-Host ""
Write-Host "=== 1. Struktura proekta i dokumentatsiya (STR-2, DOC, QA-4..6) ===" -ForegroundColor Cyan
$required = @(
    "docs\API.md", "docs\USERGUIDE.md", "docs\DEVELOPMENT.md", "docs\examples\encrypt_file_gcm.py",
    "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "README.md",
    "requirements.txt", "requirements-dev.txt",
    "cryptocore\__init__.py", "cryptocore\aes.py", "cryptocore\modes.py", "cryptocore\hash.py",
    "cryptocore\mac.py", "cryptocore\kdf.py", "cryptocore\csprng.py",
    "tests\run_tests.py", "tests\unit\test_aes.py", "tests\unit\test_hmac.py", "tests\unit\test_gcm.py",
    "tests\vectors\test_aes_modes_vectors.py", "tests\integration\test_cli_negative.py",
    "tests\integration\test_interop_openssl.py", "tests\integration\test_memory_safety.py",
    "tests\benchmarks\benchmark_aes.py"
)
foreach ($f in $required) {
    Check "fail suschestvuet: $f" (Test-Path $f)
}
$req = Get-Content "requirements.txt" -Raw
Check "requirements.txt: pycryptodome zafiksirovan (==)" ($req -match "pycryptodome==")
$sec = Get-Content "SECURITY.md" -Raw
Check "SECURITY.md soderzhit chek-list" ($sec -match "\[ \]")

Write-Host ""
Write-Host "=== 2. Publichnyj API cryptocore.* (DOC-1) ===" -ForegroundColor Cyan
$apiScript = @'
import sys
sys.path.insert(0, ".")
import cryptocore
from cryptocore.aes import encrypt_block, decrypt_block
key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
block = bytes.fromhex("00112233445566778899aabbccddeeff")
ct = encrypt_block(key, block)
ok = ct.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a" and decrypt_block(key, ct) == block
try:
    encrypt_block(b"short", block)
    rejected = False
except ValueError:
    rejected = True
print("version", cryptocore.__version__, "fips197", ok, "rejects", rejected)
sys.exit(0 if (ok and rejected and cryptocore.__version__ == "1.0.0") else 1)
'@
Set-Content -Path "$work\api.py" -Value $apiScript -Encoding ASCII
python "$work\api.py"
Check "encrypt_block: FIPS-197, ValueError na plokhoj dline, versiya 1.0.0" ($LASTEXITCODE -eq 0)

Write-Host ""
Write-Host "=== 3. Vse testy odnoj komandoj (TEST-8) ===" -ForegroundColor Cyan
if ($Coverage) {
    python tests/run_tests.py --coverage
    Check "tests/run_tests.py --coverage (pokrytie >= 90%)" ($LASTEXITCODE -eq 0)
} else {
    python tests/run_tests.py
    Check "tests/run_tests.py (unit + vectors + integration)" ($LASTEXITCODE -eq 0)
}

Write-Host ""
Write-Host "=== 4. CLI: vse rezhimy round-trip (TEST-3) ===" -ForegroundColor Cyan
foreach ($mode in @("ecb", "cbc", "cfb", "ofb", "ctr", "gcm", "etm")) {
    $code1 = Invoke-Cc "--algorithm aes --mode $mode --encrypt --key $key --input $work\plain.txt --output $work\$mode.bin" "$work\o1.txt"
    $code2 = Invoke-Cc "--algorithm aes --mode $mode --decrypt --key $key --input $work\$mode.bin --output $work\$mode.txt" "$work\o2.txt"
    $same = (Get-FileHash "$work\plain.txt").Hash -eq (Get-FileHash "$work\$mode.txt").Hash
    Check "round-trip $mode" (($code1 -eq 0) -and ($code2 -eq 0) -and $same)
}

Write-Host ""
Write-Host "=== 5. GCM + AAD (tekst i hex), negativnye sluchai (TEST-4) ===" -ForegroundColor Cyan
$code = Invoke-Cc "--algorithm aes --mode gcm --encrypt --key $key --input $work\plain.txt --output $work\g.bin --aad database_version_3.2" "$work\o3.txt"
Check "gcm --aad s tekstom (ne hex): shifrovanie" ($code -eq 0)
$code = Invoke-Cc "--algorithm aes --mode gcm --decrypt --key $key --input $work\g.bin --output $work\g.txt --aad-text database_version_3.2" "$work\o4.txt"
Check "gcm --aad-text: rasshifrovanie, [SUCCESS]" (($code -eq 0) -and ((Get-Out "$work\o4.txt") -match "\[SUCCESS\] Decryption completed successfully"))
$code = Invoke-Cc "--algorithm aes --mode gcm --decrypt --key $key --input $work\g.bin --output $work\bad.txt --aad wrongaad123" "$work\o5.txt"
Check "neverny AAD: kod 1, [ERROR] Authentication failed, faila net" (($code -eq 1) -and ((Get-Out "$work\o5.txt") -match "\[ERROR\] Authentication failed") -and (-not (Test-Path "$work\bad.txt")))
$code = Invoke-Cc "--algorithm aes --mode gcm --encrypt --key $key --input $work\plain.txt --output $work\x.bin --aad aa --aad-text x" "$work\o6.txt"
Check "--aad i --aad-text vmeste: oshibka" ($code -ne 0)
$code = Invoke-Cc "--algorithm aes --mode cbc --encrypt --key 0011223344556677889900112233445566778899001122334455667788990011 --input $work\plain.txt --output $work\x.bin" "$work\o7.txt"
Check "kliuch AES-256 (32 bajta) otklonen (tolko AES-128)" ($code -ne 0)
$code = Invoke-Cc "--algorithm aes --mode cbc --decrypt --key $key --input $work\net.bin --output $work\x.bin" "$work\o8.txt"
Check "net vkhodnogo faila: kod 1" ($code -eq 1)
$code = Invoke-Cc "--algorithm aes --mode cbc --encrypt --key $key --input $work\plain.txt --output $work\netpapki\x.bin" "$work\o9.txt"
Check "net papki dlia vyhodnogo faila: kod 1" ($code -eq 1)

Write-Host ""
Write-Host "=== 6. Hesh, HMAC, derive (TEST-3) ===" -ForegroundColor Cyan
cmd /c "python -m src.main dgst --algorithm sha256 --input $work\plain.txt > $work\h1.txt 2>&1"
$h = (Get-Out "$work\h1.txt").Trim().Split(" ")[0]
$ref = (Get-FileHash "$work\plain.txt" -Algorithm SHA256).Hash.ToLower()
Check "dgst sha256 sovpadaet s Get-FileHash" ($h -eq $ref)
$code = Invoke-Cc "dgst --algorithm sha256 --hmac --key $key --input $work\plain.txt --output $work\m.hmac" "$work\o10.txt"
$code2 = Invoke-Cc "dgst --algorithm sha256 --hmac --key $key --input $work\plain.txt --verify $work\m.hmac" "$work\o11.txt"
Check "HMAC: sozdanie i proverka [OK]" (($code -eq 0) -and ($code2 -eq 0))
$code = Invoke-Cc "dgst --algorithm sha256 --hmac --key ffeeddccbbaa99887766554433221100 --input $work\plain.txt --verify $work\m.hmac" "$work\o12.txt"
Check "HMAC: chuzhoj kliuch -> kod 1" ($code -eq 1)
$code = Invoke-Cc "derive --password password --salt 73616c74 --iterations 1 --length 20" "$work\o13.txt"
$derived = (Get-Out "$work\o13.txt").Trim().Split(" ")[0]
Check "derive: vhod RFC 6070, otvet dlia SHA-256 (120fb6cf...)" (($code -eq 0) -and ($derived -eq "120fb6cffcf8b32c43e7225256c4f837a86548c9"))

Write-Host ""
Write-Host "=== 7. Sovmestimost s OpenSSL (TEST-6) ===" -ForegroundColor Cyan
if (Get-Command openssl -ErrorAction SilentlyContinue) {
    $iv = "000102030405060708090a0b0c0d0e0f"
    cmd /c "openssl enc -aes-128-cbc -K $key -iv $iv -in $work\plain.txt -out $work\ossl.bin 2> nul"
    $code = Invoke-Cc "--algorithm aes --mode cbc --decrypt --key $key --iv $iv --input $work\ossl.bin --output $work\ossl.txt" "$work\o14.txt"
    $same = (Get-FileHash "$work\plain.txt").Hash -eq (Get-FileHash "$work\ossl.txt").Hash
    Check "OpenSSL (CBC) -> CryptoCore: fail rasshifrovan" (($code -eq 0) -and $same)
    cmd /c "openssl dgst -sha256 $work\plain.txt > $work\ossl_h.txt 2>&1"
    Check "sha256: sovpadenie s openssl dgst" ((Get-Out "$work\ossl_h.txt") -match $h)
} else {
    Write-Host "SKIP: openssl ne nayden v PATH (testy sovmestimosti s OpenSSL v run_tests.py tozhe propuscheny)" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "=== 8. Bezopasnost kodovoj bazy (QA-1) ===" -ForegroundColor Cyan
$rnd = Get-ChildItem -Path src, cryptocore -Recurse -Filter *.py | Select-String -Pattern "^\s*(import random|from random import)"
Check "v src/ i cryptocore/ net 'import random'" ($null -eq $rnd)
$hexKeys = Get-ChildItem -Path src, cryptocore -Recurse -Filter *.py | Select-String -Pattern "['""][0-9a-fA-F]{32,}['""]"
Check "v src/ i cryptocore/ net zashitykh hex-kliuchej" ($null -eq $hexKeys)

Write-Host ""
if ($Bench) {
    Write-Host "=== 9. TEST-5: benchmarks ===" -ForegroundColor Cyan
    python -m tests.benchmarks.benchmark_aes --size-mb 1
    Check "benchmark_aes" ($LASTEXITCODE -eq 0)
    python -m tests.benchmarks.benchmark_hash --sizes 0.1 1
    Check "benchmark_hash" ($LASTEXITCODE -eq 0)
    python -m tests.benchmarks.benchmark_pbkdf2 --iterations 1000 10000
    Check "benchmark_pbkdf2" ($LASTEXITCODE -eq 0)
} else {
    Write-Host "=== 9. TEST-5: benchmarks propushcheny (klyuch -Bench) ===" -ForegroundColor Yellow
}

# уборка временных файлов
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ""
if ($script:failed -eq 0) {
    Write-Host "VSE PROVERKI PROSHLI" -ForegroundColor Green
    exit 0
} else {
    Write-Host "PROVALENO PROVEROK: $($script:failed)" -ForegroundColor Red
    exit 1
}
