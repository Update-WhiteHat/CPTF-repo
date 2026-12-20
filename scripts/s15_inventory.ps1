# S1.5 清单确认：枚举 E:\Yuanbao 与 E:\Yuanbao\UpdateSvr
# 只读：不写、不执行、不改动目标文件
$ErrorActionPreference = 'SilentlyContinue'
$OutputEncoding = [Console]::OutputEncoding = [Text.Encoding]::UTF8

$roots = @('E:\Yuanbao', 'E:\Yuanbao\UpdateSvr')

function Get-SigInfo($p) {
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $p
    if (-not $s) { return 'ERR' }
    $st = [string]$s.Status
    if ($st -eq 'Valid') { return ('VALID|' + $s.SignerCertificate.Subject) }
    return $st
  } catch { return 'ERR' }
}

$sigExt = @('.exe','.dll','.sys','.ps1','.bat','.cmd','.vbs','.js','.msi','.ocx','.cpl','.scr','.node')
$pkgExt = @('.zip','.7z','.cab','.pkg','.rar','.tar','.gz','.tgz','.msi','.cab','.delta','.bin','.exe.update','.upd','.pak','.nupkg')

foreach ($root in $roots) {
  Write-Output ("==== ROOT: " + $root + " ====")
  if (-not (Test-Path -LiteralPath $root)) { Write-Output "MISSING_ROOT"; continue }

  # 目录 ACL 摘要
  try {
    $acl = Get-Acl -LiteralPath $root
    Write-Output ("OWNER: " + $acl.Owner)
  } catch {}

  # 一级子项
  Write-Output "---- TOP-LEVEL ----"
  Get-ChildItem -LiteralPath $root -Force | ForEach-Object {
    $t = if ($_.PSIsContainer) { 'DIR ' } else { 'FILE' }
    $sz = if ($_.PSIsContainer) { 0 } else { $_.Length }
    $mt = '{0:yyyy-MM-dd HH:mm:ss}' -f $_.LastWriteTime
    Write-Output ("$t`t$mt`t$sz`t" + $_.Name)
  }

  # 全量（含子目录），最多 4000 条
  Write-Output "---- FILES (recursive) ----"
  $files = Get-ChildItem -LiteralPath $root -Recurse -Force -File | Select-Object -First 4000
  Write-Output ("TOTAL_FILE_COUNT: " + $files.Count)
  foreach ($f in $files) {
    $ext = $f.Extension.ToLower()
    $sig = ''
    if ($sigExt -contains $ext) { $sig = Get-SigInfo $f.FullName }
    $mt = '{0:yyyy-MM-dd HH:mm:ss}' -f $f.LastWriteTime
    Write-Output ("F`t$mt`t" + $f.Length + "`t" + $ext + "`t" + $sig + "`t" + $f.FullName)
  }

  # 按扩展名汇总
  Write-Output "---- EXT SUMMARY ----"
  $files | Group-Object { $_.Extension.ToLower() } | Sort-Object Count -Descending | ForEach-Object {
    $cat = 'other'
    if ($sigExt -contains $_.Name) { $cat = 'code' }
    if ($pkgExt -contains $_.Name) { $cat = 'package' }
    Write-Output ("EXT`t" + $_.Name + "`tcount=" + $_.Count + "`tbytes=" + (($_.Group | Measure-Object Length -Sum).Sum) + "`tcat=" + $cat)
  }
  Write-Output ""
}

Write-Output "==== DONE ===="
