# ======================================================================
# Проверка CryptoCore, спринт 6 (GCM, AAD, Encrypt-then-MAC).
# Запуск:                .\test_sprint6.ps1
# Большой AAD (TEST-7):  .\test_sprint6.ps1 -LargeAadMb 1024   (по умолчанию 4 МиБ)
# Файл сохранён в UTF-8 с BOM (нужно для Windows PowerShell 5.1);
# выводимые строки написаны латиницей, чтобы не зависеть от кодовой страницы.
# ======================================================================
param([int]$LargeAadMb = 4)

$script:failed = 0
$key = "00112233445566778899aabbccddeeff"

function Check($name, $condition) {
    # единая точка учёта результатов: печатает OK/FAIL и считает провалы
    if ($condition) {
        Write-Host "OK: $name" -ForegroundColor Green
    } else {
        Write-Host "FAIL: $name" -ForegroundColor Red
        $script:failed = $script:failed + 1
    }
}

function New-BytesFile($path, [byte[]]$bytes) {
    [System.IO.File]::WriteAllBytes((Join-Path (Get-Location) $path), $bytes)
}

function Get-Bytes($path) {
    return [System.IO.File]::ReadAllBytes((Join-Path (Get-Location) $path))
}

function Get-Hex($path) {
    return ([System.BitConverter]::ToString((Get-Bytes $path))).Replace("-", "").ToLower()
}

function Same-File($a, $b) {
    return ((Get-FileHash $a -Algorithm SHA256).Hash -eq (Get-FileHash $b -Algorithm SHA256).Hash)
}

function Invoke-Cc($argLine, $outFile) {
    # stdout и stderr уходят в один файл через cmd (в PowerShell 5.1 так надёжнее);
    # возвращается код завершения утилиты
    cmd /c "python -m src.main --algorithm aes $argLine > $outFile 2>&1"
    return $LASTEXITCODE
}

function Flip-Byte($src, $dst, $index) {
    # копия файла с изменённым одним битом в байте $index
    $b = Get-Bytes $src
    $b[$index] = $b[$index] -bxor 1
    New-BytesFile $dst $b
}

# эталонный GCM из библиотеки (openssl enc не поддерживает AEAD)
$refScript = @'
import sys
sys.path.insert(0, ".")
from tests.tools.gcm_reference import reference_encrypt
key, nonce, aad = (bytes.fromhex(a) for a in sys.argv[1:4])
with open(sys.argv[4], "rb") as f:
    plaintext = f.read()
result = reference_encrypt(key, nonce, plaintext, aad)
print("NOREF" if result is None else result.hex())
'@
Set-Content -Path "_ref_gcm.py" -Value $refScript -Encoding ASCII

# TEST-7: AAD из генератора порциями; результат не должен зависеть от размера порции
$largeScript = @'
import sys
sys.path.insert(0, ".")
from src.modes.gcm import gcm_encrypt
mb = int(sys.argv[1])
key, nonce = bytes(range(16)), bytes(12)
pattern = bytes(range(32))
def stream(piece_size):
    piece = pattern * (piece_size // 32)
    for _ in range(mb * 1024 * 1024 // piece_size):
        yield piece
tag_a = gcm_encrypt(key, nonce, b"", stream(65536))
tag_b = gcm_encrypt(key, nonce, b"", stream(4096))
print(tag_a.hex())
sys.exit(0 if tag_a == tag_b and len(tag_a) == 16 else 1)
'@
Set-Content -Path "_large_aad.py" -Value $largeScript -Encoding ASCII

Write-Host ""
Write-Host "=== 1. Avtotesty (GCM, EtM, CLI + regressiya) ===" -ForegroundColor Cyan
python -m tests.unit.test_gcm
Check "tests.unit.test_gcm (NIST, round-trip, tamper, nonce, AAD)" ($LASTEXITCODE -eq 0)
python -m tests.unit.test_etm
Check "tests.unit.test_etm (Encrypt-then-MAC)" ($LASTEXITCODE -eq 0)
python -m tests.integration.test_cli_gcm
Check "tests.integration.test_cli_gcm (CLI)" ($LASTEXITCODE -eq 0)
python -m tests.vectors.test_hmac_vectors
Check "tests.vectors.test_hmac_vectors" ($LASTEXITCODE -eq 0)
python -m tests.integration.test_cli_mac
Check "tests.integration.test_cli_mac" ($LASTEXITCODE -eq 0)
python -m tests.unit.test_hash
Check "tests.unit.test_hash" ($LASTEXITCODE -eq 0)
python -m tests.integration.test_cli_roundtrip
Check "tests.integration.test_cli_roundtrip" ($LASTEXITCODE -eq 0)
python -m tests.integration.test_cli_modes
Check "tests.integration.test_cli_modes" ($LASTEXITCODE -eq 0)
python -m tests.unit.test_csprng
Check "tests.unit.test_csprng" ($LASTEXITCODE -eq 0)

Write-Host ""
Write-Host "=== 2. TEST-1: vektor NIST cherez CLI ===" -ForegroundColor Cyan
New-BytesFile "zero16.bin" (New-Object byte[] 16)
$code = Invoke-Cc "--mode gcm --encrypt --key 00000000000000000000000000000000 --iv 000000000000000000000000 --input zero16.bin --output kat.bin" "o1.txt"
Check "KAT: kod 0" ($code -eq 0)
Check "KAT: nonce || C || tag (NIST test case 2)" ((Get-Hex "kat.bin") -eq ("0" * 24 + "0388dace60b6a392f328c2b971b2fe78" + "ab6e47d42cec13bdf53a67b21257bddf"))
Check "preduprezhdenie o iavnom nonce" ((Get-Content o1.txt -Raw) -match 'WARNING')

Write-Host ""
Write-Host "=== 3. TEST-2: round-trip s AAD ===" -ForegroundColor Cyan
Set-Content -Path "plain.txt" -Value "Hello GCM world" -Encoding ASCII
$code = Invoke-Cc "--mode gcm --encrypt --key $key --input plain.txt --output c.bin --aad aabbccddeeff" "o2.txt"
Check "shifrovanie, kod 0" ($code -eq 0)
Check "razmer: 12 + dlina + 16" ((Get-Bytes "c.bin").Length -eq (12 + (Get-Bytes "plain.txt").Length + 16))
$code = Invoke-Cc "--mode gcm --decrypt --key $key --input c.bin --output d.txt --aad aabbccddeeff" "o3.txt"
Check "rasshifrovanie, kod 0" ($code -eq 0)
Check "soobshchenie [SUCCESS]" ((Get-Content o3.txt -Raw) -match '\[SUCCESS\] Decryption completed successfully')
Check "tekst sovpal s originalom" (Same-File "plain.txt" "d.txt")

Write-Host ""
Write-Host "=== 4. TEST-3: nevernyi AAD ===" -ForegroundColor Cyan
Remove-Item bad.txt -ErrorAction SilentlyContinue
$code = Invoke-Cc "--mode gcm --decrypt --key $key --input c.bin --output bad.txt --aad aabbccddee00" "o4.txt"
Check "kod 1" ($code -eq 1)
Check "soobshchenie ob oshibke autentifikacii" ((Get-Content o4.txt -Raw) -match 'Authentication failed')
Check "vyhodnoi fail NE sozdan" (-not (Test-Path bad.txt))
$code = Invoke-Cc "--mode gcm --decrypt --key $key --input c.bin --output bad.txt" "o4b.txt"
Check "AAD ne ukazan pri rasshifrovanii: kod 1, faila net" (($code -eq 1) -and (-not (Test-Path bad.txt)))

Write-Host ""
Write-Host "=== 5. TEST-4: izmenenie shifrotexta, tega, nonce ===" -ForegroundColor Cyan
$last = (Get-Bytes "c.bin").Length - 1
foreach ($pos in 0, 12, 14, $last) {
    Remove-Item bad.txt -ErrorAction SilentlyContinue
    Flip-Byte "c.bin" "t.bin" $pos
    $code = Invoke-Cc "--mode gcm --decrypt --key $key --input t.bin --output bad.txt --aad aabbccddeeff" "o5.txt"
    Check "bit v pozicii ${pos}: kod 1, faila net" (($code -eq 1) -and (-not (Test-Path bad.txt)))
}
Remove-Item bad.txt -ErrorAction SilentlyContinue
$code = Invoke-Cc "--mode gcm --decrypt --key ff112233445566778899aabbccddeeff --input c.bin --output bad.txt --aad aabbccddeeff" "o6.txt"
Check "drugoi kliuch: kod 1, faila net" (($code -eq 1) -and (-not (Test-Path bad.txt)))

Write-Host ""
Write-Host "=== 6. TEST-5: nonce unikalen pri kazhdom shifrovanii ===" -ForegroundColor Cyan
$seen = @{}
foreach ($i in 1..20) {
    $code = Invoke-Cc "--mode gcm --encrypt --key $key --input plain.txt --output n$i.bin" "o7.txt"
    $seen[(Get-Hex "n$i.bin").Substring(0, 24)] = 1
    Remove-Item "n$i.bin" -ErrorAction SilentlyContinue
}
Check "20 shifrovanii dali 20 raznyh nonce (1000 - v avtotestah)" ($seen.Count -eq 20)

Write-Host ""
Write-Host "=== 7. TEST-6: pustoi AAD i pustoi fail ===" -ForegroundColor Cyan
$code = Invoke-Cc "--mode gcm --encrypt --key $key --input plain.txt --output e.bin" "o8.txt"
$code2 = Invoke-Cc "--mode gcm --decrypt --key $key --input e.bin --output e.txt" "o9.txt"
Check "bez --aad: round-trip" (($code -eq 0) -and ($code2 -eq 0) -and (Same-File "plain.txt" "e.txt"))
New-BytesFile "empty.bin" ([byte[]]@())
$code = Invoke-Cc "--mode gcm --encrypt --key $key --input empty.bin --output ee.bin --aad 01" "o10.txt"
Check "pustoi fail: razmer 28 (nonce + tag)" (($code -eq 0) -and ((Get-Bytes "ee.bin").Length -eq 28))
$code = Invoke-Cc "--mode gcm --decrypt --key $key --input ee.bin --output ee.txt --aad 01" "o11.txt"
Check "pustoi fail: rasshifrovanie" (($code -eq 0) -and ((Get-Bytes "ee.txt").Length -eq 0))

Write-Host ""
Write-Host "=== 8. TEST-7: bolshoi AAD porciiami ($LargeAadMb MiB) ===" -ForegroundColor Cyan
$sw = [System.Diagnostics.Stopwatch]::StartNew()
python _large_aad.py $LargeAadMb
$largeCode = $LASTEXITCODE
$sw.Stop()
Write-Host ("vremya: {0:N0} s" -f $sw.Elapsed.TotalSeconds)
Check "tag ne zavisit ot razmera porcii" ($largeCode -eq 0)

Write-Host ""
Write-Host "=== 9. TEST-8: sverka s etalonnoi bibliotekoi ===" -ForegroundColor Cyan
$nonce = "cafebabefacedbaddecaf888"
$aadHex = "feedfacedeadbeeffeedfacedeadbeefabaddad2"
$refKey = "feffe9928665731c6d6a8f9467308308"
$ref = (python _ref_gcm.py $refKey $nonce $aadHex plain.txt).Trim()
if ($ref -eq "NOREF") {
    Write-Host "SKIP: net pycryptodome s GCM i net cryptography" -ForegroundColor Yellow
} else {
    $code = Invoke-Cc "--mode gcm --encrypt --key $refKey --nonce $nonce --aad $aadHex --input plain.txt --output ref.bin" "o12.txt"
    Check "nash GCM == etalon (nonce || C || tag)" ((Get-Hex "ref.bin") -eq ($nonce + $ref))
}

Write-Host ""
Write-Host "=== 10. TEST-9: Encrypt-then-MAC ===" -ForegroundColor Cyan
$code = Invoke-Cc "--mode etm --encrypt --key $key --input plain.txt --output etm.bin --aad 0102" "o13.txt"
Check "etm: shifrovanie, razmer 16 + dlina + 32" (($code -eq 0) -and ((Get-Bytes "etm.bin").Length -eq (16 + (Get-Bytes "plain.txt").Length + 32)))
$code = Invoke-Cc "--mode etm --decrypt --key $key --input etm.bin --output etm.txt --aad 0102" "o14.txt"
Check "etm: round-trip" (($code -eq 0) -and (Same-File "plain.txt" "etm.txt"))
Remove-Item bad.txt -ErrorAction SilentlyContinue
$code = Invoke-Cc "--mode etm --decrypt --key $key --input etm.bin --output bad.txt --aad 0103" "o15.txt"
Check "etm: nevernyi AAD: kod 1, faila net" (($code -eq 1) -and (-not (Test-Path bad.txt)))
Flip-Byte "etm.bin" "t2.bin" 20
$code = Invoke-Cc "--mode etm --decrypt --key $key --input t2.bin --output bad.txt --aad 0102" "o16.txt"
Check "etm: izmenenie shifrotexta: kod 1, faila net" (($code -eq 1) -and (-not (Test-Path bad.txt)))
Flip-Byte "etm.bin" "t3.bin" 3
$code = Invoke-Cc "--mode etm --decrypt --key $key --input t3.bin --output bad.txt --aad 0102" "o17.txt"
Check "etm: izmenenie IV: kod 1, faila net" (($code -eq 1) -and (-not (Test-Path bad.txt)))

Write-Host ""
Write-Host "=== 11. Oshibki argumentov i regressiya ===" -ForegroundColor Cyan
$code = Invoke-Cc "--mode gcm --encrypt --key $key --input plain.txt --output x.bin --aad aa --aad-text x" "o18.txt"
Check "--aad i --aad-text vmeste: oshibka" ($code -ne 0)
$code = Invoke-Cc "--mode gcm --encrypt --key $key --input plain.txt --output x.bin --iv 00" "o19.txt"
Check "nonce ne 12 bait: oshibka" ($code -ne 0)
$code = Invoke-Cc "--mode cbc --encrypt --key $key --input plain.txt --output x.bin --aad aa" "o20.txt"
Check "--aad dlia cbc: oshibka" ($code -ne 0)
$code = Invoke-Cc "--mode cbc --encrypt --key $key --input plain.txt --output cbc.bin" "o21.txt"
$code2 = Invoke-Cc "--mode cbc --decrypt --key $key --input cbc.bin --output cbc.txt" "o22.txt"
Check "cbc po-prezhnemu rabotaet" (($code -eq 0) -and ($code2 -eq 0) -and (Same-File "plain.txt" "cbc.txt"))

# уборка временных файлов
Remove-Item _ref_gcm.py, _large_aad.py, zero16.bin, kat.bin, plain.txt, c.bin, d.txt, bad.txt, t.bin, e.bin, e.txt, empty.bin, ee.bin, ee.txt, ref.bin, etm.bin, etm.txt, t2.bin, t3.bin, x.bin, cbc.bin, cbc.txt -ErrorAction SilentlyContinue
Remove-Item o1.txt, o2.txt, o3.txt, o4.txt, o4b.txt, o5.txt, o6.txt, o7.txt, o8.txt, o9.txt, o10.txt, o11.txt, o12.txt, o13.txt, o14.txt, o15.txt, o16.txt, o17.txt, o18.txt, o19.txt, o20.txt, o21.txt, o22.txt -ErrorAction SilentlyContinue

Write-Host ""
if ($script:failed -eq 0) {
    Write-Host "VSE PROVERKI PROSHLI" -ForegroundColor Green
    exit 0
} else {
    Write-Host "PROVALENO PROVEROK: $($script:failed)" -ForegroundColor Red
    exit 1
}
