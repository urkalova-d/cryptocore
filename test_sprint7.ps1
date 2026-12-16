# ======================================================================
# Проверка CryptoCore, спринт 7 (derive: PBKDF2-HMAC-SHA256, иерархия ключей).
# Запуск:               .\test_sprint7.ps1
# С замером TEST-8:     .\test_sprint7.ps1 -Bench    (10k, 100k и 1M итераций;
#                       1M на чистом Python - порядка 5-15 минут)
# Файл сохранён в UTF-8 с BOM (нужно для Windows PowerShell 5.1);
# выводимые строки написаны латиницей, чтобы не зависеть от кодовой страницы.
# ======================================================================
param([switch]$Bench)

$script:failed = 0
$salt = "00112233445566778899aabbccddeeff"

function Check($name, $condition) {
    # единая точка учёта результатов: печатает OK/FAIL и считает провалы
    if ($condition) {
        Write-Host "OK: $name" -ForegroundColor Green
    } else {
        Write-Host "FAIL: $name" -ForegroundColor Red
        $script:failed = $script:failed + 1
    }
}

function Invoke-Derive($argLine, $outFile, $errFile) {
    # stdout и stderr пишем в разные файлы: в stdout только "KEY SALT",
    # предупреждения идут в stderr; код завершения возвращаем
    cmd /c "python -m src.main derive $argLine > $outFile 2> $errFile"
    return $LASTEXITCODE
}

function Get-Out($path) {
    return (Get-Content $path -Raw)
}

function Get-FirstToken($text) {
    return ($text.Trim() -split '\s+')[0]
}

# эталон: hashlib.pbkdf2_hmac (C, OpenSSL); аргументы: пароль, соль hex, итерации, длина
$refScript = @'
import hashlib, sys
print(hashlib.pbkdf2_hmac("sha256", sys.argv[1].encode("utf-8"), bytes.fromhex(sys.argv[2]),
                          int(sys.argv[3]), int(sys.argv[4])).hex())
'@
Set-Content -Path "_ref_pbkdf2.py" -Value $refScript -Encoding ASCII

# иерархия ключей: детерминизм (TEST-5) и разделение контекстов (TEST-6)
$hierScript = @'
import sys
sys.path.insert(0, ".")
from src.kdf.hkdf import derive_key
master = b"0" * 32
key1 = derive_key(master, "encryption", 32)
key2 = derive_key(master, "authentication", 32)
print("Key1:", key1.hex())
print("Key2:", key2.hex())
same = derive_key(master, "encryption", 32) == key1
different = key1 != key2
long_ok = len(derive_key(master, "encryption", 100)) == 100
print("Deterministic:", same, "Different:", different, "Length100:", long_ok)
sys.exit(0 if (same and different and long_ok) else 1)
'@
Set-Content -Path "_hier.py" -Value $hierScript -Encoding ASCII

Write-Host ""
Write-Host "=== 1. Avtotesty (KDF + regressiya) ===" -ForegroundColor Cyan
python -m tests.vectors.test_pbkdf2_vectors
Check "tests.vectors.test_pbkdf2_vectors (RFC 6070 vhody, hashlib, 1-100, OpenSSL)" ($LASTEXITCODE -eq 0)
python -m tests.unit.test_hkdf
Check "tests.unit.test_hkdf (derive_key)" ($LASTEXITCODE -eq 0)
python -m tests.integration.test_cli_derive
Check "tests.integration.test_cli_derive (CLI, 1000 soley)" ($LASTEXITCODE -eq 0)
python -m tests.unit.test_hash
Check "tests.unit.test_hash" ($LASTEXITCODE -eq 0)
python -m tests.vectors.test_hmac_vectors
Check "tests.vectors.test_hmac_vectors" ($LASTEXITCODE -eq 0)
python -m tests.integration.test_cli_mac
Check "tests.integration.test_cli_mac" ($LASTEXITCODE -eq 0)
python -m tests.unit.test_gcm
Check "tests.unit.test_gcm" ($LASTEXITCODE -eq 0)
python -m tests.integration.test_cli_gcm
Check "tests.integration.test_cli_gcm" ($LASTEXITCODE -eq 0)
python -m tests.integration.test_cli_roundtrip
Check "tests.integration.test_cli_roundtrip" ($LASTEXITCODE -eq 0)
python -m tests.integration.test_cli_modes
Check "tests.integration.test_cli_modes" ($LASTEXITCODE -eq 0)

Write-Host ""
Write-Host "=== 2. TEST-1: vhody RFC 6070 cherez CLI (otvety dlia SHA-256) ===" -ForegroundColor Cyan
Write-Host "Zamechanie: znacheniya 0c60c80f..., ea6c014d... iz TZ otnosyatsya k SHA-1; dlia SHA-256 otvety drugie."
$code = Invoke-Derive "--password password --salt 73616c74 --iterations 1 --length 32" "o1.txt" "e1.txt"
Check "iter 1: kod 0" ($code -eq 0)
Check "iter 1: znachenie" ((Get-FirstToken (Get-Out "o1.txt")) -eq "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
Check "format vyvoda KEY SALT (sol v hex)" ((Get-Out "o1.txt").Trim() -match '^[0-9a-f]{64} 73616c74$')
Check "preduprezhdenie v stderr, ne v stdout" (((Get-Out "e1.txt") -match 'WARNING') -and -not ((Get-Out "o1.txt") -match 'WARNING'))
$code = Invoke-Derive "--password password --salt 73616c74 --iterations 2 --length 32" "o2.txt" "e2.txt"
Check "iter 2: znachenie" ((Get-FirstToken (Get-Out "o2.txt")) -eq "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")
$code = Invoke-Derive "--password password --salt 73616c74 --iterations 4096 --length 32" "o3.txt" "e3.txt"
Check "iter 4096: znachenie" ((Get-FirstToken (Get-Out "o3.txt")) -eq "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
$code = Invoke-Derive "--password password --salt 73616c74 --iterations 1 --length 20" "o4.txt" "e4.txt"
Check "dlina 20 bait" ((Get-FirstToken (Get-Out "o4.txt")) -eq "120fb6cffcf8b32c43e7225256c4f837a86548c9")

Write-Host ""
Write-Host "=== 3. TEST-2: povtoriaemost ===" -ForegroundColor Cyan
$values = @()
foreach ($i in 1..3) {
    $code = Invoke-Derive "--password MyPass --salt $salt --iterations 5000 --length 32" "o5.txt" "e5.txt"
    $values += (Get-Out "o5.txt").Trim()
}
Check "3 zapuska s odinakovymi parametrami dali odin rezultat" (($values[0] -eq $values[1]) -and ($values[1] -eq $values[2]))

Write-Host ""
Write-Host "=== 4. TEST-3: dliny kliucha (sverka s hashlib) ===" -ForegroundColor Cyan
foreach ($len in 1, 2, 16, 31, 32, 33, 64, 65, 100) {
    $code = Invoke-Derive "--password test --salt $salt --iterations 10 --length $len" "o6.txt" "e6.txt"
    $mine = Get-FirstToken (Get-Out "o6.txt")
    $ref = (python _ref_pbkdf2.py test $salt 10 $len).Trim()
    Check "length $len bait" (($code -eq 0) -and ($mine.Length -eq (2 * $len)) -and ($mine -eq $ref))
}

Write-Host ""
Write-Host "=== 5. TEST-4: sverka s OpenSSL ===" -ForegroundColor Cyan
Write-Host "Zamechanie: komanda iz TZ bez digest:SHA256 schitaet SHA-1, a salt: - tekst; nuzhny digest:SHA256 i hexsalt:."
if (Get-Command openssl -ErrorAction SilentlyContinue) {
    cmd /c "openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt pass:test -kdfopt hexsalt:1234567890abcdef -kdfopt iter:1000 PBKDF2 > ossl.txt 2>&1"
    if ($LASTEXITCODE -eq 0) {
        $theirs = ((Get-Out "ossl.txt") -replace '[:\s]', '').ToLower()
        $code = Invoke-Derive "--password test --salt 1234567890abcdef --iterations 1000 --length 32" "o7.txt" "e7.txt"
        Check "cryptocore == openssl kdf PBKDF2 (SHA256)" ((Get-FirstToken (Get-Out "o7.txt")) -eq $theirs)
    } else {
        Write-Host "SKIP: etot openssl ne podderzhivaet komandu kdf" -ForegroundColor Yellow
    }
} else {
    Write-Host "SKIP: openssl ne naiden v PATH (sverka s hashlib vyshe uzhe sdelana)" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "=== 6. TEST-5, TEST-6: ierarhiia kliuchei ===" -ForegroundColor Cyan
python _hier.py
Check "derive_key: determinirovan, konteksty dayut raznye kliuchi, dlina 100" ($LASTEXITCODE -eq 0)

Write-Host ""
Write-Host "=== 7. TEST-7: sol generiruetsia sluchaino ===" -ForegroundColor Cyan
$seen = @{}
foreach ($i in 1..30) {
    $code = Invoke-Derive "--password pw --iterations 1 --length 16" "o8.txt" "e8.txt"
    $parts = (Get-Out "o8.txt").Trim() -split ' '
    $seen[$parts[1]] = 1
}
Check "30 zapuskov dali 30 raznyh soley (1000 - v avtotestah)" ($seen.Count -eq 30)
Check "sol 16 bait (32 hex)" ($parts[1].Length -eq 32)

Write-Host ""
Write-Host "=== 8. --output: syrye bajty, sol ne v fajle ===" -ForegroundColor Cyan
Remove-Item key.bin -ErrorAction SilentlyContinue
$code = Invoke-Derive "--password app_key --salt $salt --iterations 10000 --length 16 --output key.bin" "o9.txt" "e9.txt"
$keyBytes = [System.IO.File]::ReadAllBytes((Join-Path (Get-Location) "key.bin"))
$keyHex = ([System.BitConverter]::ToString($keyBytes)).Replace("-", "").ToLower()
$ref = (python _ref_pbkdf2.py app_key $salt 10000 16).Trim()
Check "kod 0" ($code -eq 0)
Check "razmer fajla = 16 bait (ne hex)" ($keyBytes.Length -eq 16)
Check "soderzhimoe = pravilnyi kliuch" ($keyHex -eq $ref)
Check "kliuch ne pechataetsia v konsol, sol pokazana" ((-not ((Get-Out "o9.txt") -match $ref)) -and ((Get-Out "o9.txt") -match $salt))

Write-Host ""
Write-Host "=== 9. Parol iz fajla i iz peremennoi okruzheniia ===" -ForegroundColor Cyan
$expected = (python _ref_pbkdf2.py secret $salt 2000 16).Trim()
Set-Content -Path "pw.txt" -Value "secret" -Encoding ASCII
$code = Invoke-Derive "--password-file pw.txt --salt $salt --iterations 2000 --length 16" "o10.txt" "e10.txt"
Check "--password-file (perevod stroki v konce ignoriruetsia)" ((Get-FirstToken (Get-Out "o10.txt")) -eq $expected)
$env:CRYPTOCORE_PW = "secret"
$code = Invoke-Derive "--password-env CRYPTOCORE_PW --salt $salt --iterations 2000 --length 16" "o11.txt" "e11.txt"
Remove-Item Env:\CRYPTOCORE_PW -ErrorAction SilentlyContinue
Check "--password-env" ((Get-FirstToken (Get-Out "o11.txt")) -eq $expected)

Write-Host ""
Write-Host "=== 10. Oshibki argumentov ===" -ForegroundColor Cyan
$code = Invoke-Derive "--salt $salt" "oe.txt" "ee.txt"
Check "bez parolya: oshibka" ($code -ne 0)
$code = Invoke-Derive "--password a --salt zz" "oe.txt" "ee.txt"
Check "sol ne hex: oshibka" ($code -ne 0)
$code = Invoke-Derive "--password a --salt abc" "oe.txt" "ee.txt"
Check "sol nechetnoi dliny: oshibka" ($code -ne 0)
$code = Invoke-Derive "--password a --iterations 0" "oe.txt" "ee.txt"
Check "iterations 0: oshibka" ($code -ne 0)
$code = Invoke-Derive "--password a --length 0" "oe.txt" "ee.txt"
Check "length 0: oshibka" ($code -ne 0)
$code = Invoke-Derive "--password a --algorithm scrypt" "oe.txt" "ee.txt"
Check "algorithm scrypt (poka ne podderzhan): oshibka" ($code -ne 0)
$code = Invoke-Derive "--password-env CRYPTOCORE_NO_SUCH_VAR" "oe.txt" "ee.txt"
Check "net takoi peremennoi okruzheniia: oshibka" ($code -ne 0)
$code = Invoke-Derive "--password-file net_takogo.txt" "oe.txt" "ee.txt"
Check "net fajla s parolem: oshibka" ($code -ne 0)

Write-Host ""
Write-Host "=== 11. Kliuch iz parolya dlia shifrovaniia + regressiya ===" -ForegroundColor Cyan
$code = Invoke-Derive "--password MyPass --salt $salt --iterations 3000 --length 16" "o12.txt" "e12.txt"
$aesKey = Get-FirstToken (Get-Out "o12.txt")
Set-Content -Path "plain.txt" -Value "hello kdf" -Encoding ASCII
cmd /c "python -m src.main --algorithm aes --mode gcm --encrypt --key $aesKey --input plain.txt --output c.bin > nul 2>&1"
$code1 = $LASTEXITCODE
cmd /c "python -m src.main --algorithm aes --mode gcm --decrypt --key $aesKey --input c.bin --output d.txt > nul 2>&1"
$code2 = $LASTEXITCODE
Check "kliuch iz derive podhodit dlia AES-GCM (round-trip)" (($code1 -eq 0) -and ($code2 -eq 0) -and ((Get-FileHash plain.txt).Hash -eq (Get-FileHash d.txt).Hash))
cmd /c "python -m src.main dgst --algorithm sha256 --input plain.txt > oh.txt 2>&1"
Check "dgst sha256 po-prezhnemu rabotaet" ((Get-FirstToken (Get-Out "oh.txt")).Length -eq 64)

Write-Host ""
if ($Bench) {
    Write-Host "=== 12. TEST-8: vremia dlia 10k, 100k, 1M iteracij ===" -ForegroundColor Cyan
    python -m tests.benchmarks.benchmark_pbkdf2 --output pbkdf2_bench.md
    Check "zamer vypolnen, kliuchi sovpali s hashlib (tablitsa v pbkdf2_bench.md)" ($LASTEXITCODE -eq 0)
} else {
    Write-Host "=== 12. TEST-8: zamer propushchen (zapustite s klyuchom -Bench) ===" -ForegroundColor Yellow
}

# уборка временных файлов
Remove-Item _ref_pbkdf2.py, _hier.py, key.bin, pw.txt, plain.txt, c.bin, d.txt, ossl.txt -ErrorAction SilentlyContinue
Remove-Item o1.txt, o2.txt, o3.txt, o4.txt, o5.txt, o6.txt, o7.txt, o8.txt, o9.txt, o10.txt, o11.txt, o12.txt, oh.txt, oe.txt -ErrorAction SilentlyContinue
Remove-Item e1.txt, e2.txt, e3.txt, e4.txt, e5.txt, e6.txt, e7.txt, e8.txt, e9.txt, e10.txt, e11.txt, e12.txt, ee.txt -ErrorAction SilentlyContinue

Write-Host ""
if ($script:failed -eq 0) {
    Write-Host "VSE PROVERKI PROSHLI" -ForegroundColor Green
    exit 0
} else {
    Write-Host "PROVALENO PROVEROK: $($script:failed)" -ForegroundColor Red
    exit 1
}
