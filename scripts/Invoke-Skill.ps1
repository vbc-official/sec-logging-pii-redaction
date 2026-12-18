<#
.SYNOPSIS
PowerShell runner for standalone skill repository sec-logging-pii-redaction.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/sec-logging-pii-redaction'
)

$ErrorActionPreference = 'Stop'
$SkillId = '174'
$SkillSlug = 'sec-logging-pii-redaction'
$RepoUrl = 'https://github.com/vbc-official/sec-logging-pii-redaction.git'

$RequiredInputs = @(
    @{ Field = 'Logging & APM Stack'; Detail = 'Logger library (Pino, Winston, structlog, slog) and APM/error tracker (Sentry, Datadog, OTel).' },
    @{ Field = 'Sensitive Data Classes'; Detail = 'Auth headers, cookies, JWTs, API keys, passwords, payment fields, SSNs, and PII.' },
    @{ Field = 'Log Sink & Retention'; Detail = 'Where logs are shipped (CloudWatch, Datadog, ELK) and who has read access.' },
    @{ Field = 'Debugging Needs'; Detail = 'Correlation IDs and safe diagnostic fields required by on-call engineers.' }
)
$Checklist = @(
    'Structured logger config with key-path and regex secret/PII redaction.',
    'Sanitized error-tracker (`beforeSend`) and HTTP access-log configuration.',
    'Safe HTTP error serializer stripping Axios/Fetch config secrets.',
    'Automated test suite asserting `[REDACTED]` output for secrets and PII.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Automated PII and Secret Redaction in Logs and Error Trackers'
            Category = 'Cybersecurity & AppSec'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
