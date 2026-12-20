$ErrorActionPreference = "Stop"

function Set-VercelEnv([string] $Name, [string] $Value) {
    $Value | npx --yes vercel@latest env add $Name --environment production --force --yes
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to update Vercel variable $Name."
    }
}

$supabaseUrl = (Read-Host "Supabase Project URL").Trim().TrimEnd("/")
if ($supabaseUrl -notmatch '^https://[a-zA-Z0-9-]+\.supabase\.co$') {
    throw "Enter the project's https://...supabase.co URL."
}
$supabaseAnonKey = (Read-Host "Supabase anon/publishable key").Trim()
if ([string]::IsNullOrWhiteSpace($supabaseAnonKey)) {
    throw "The Supabase anon/publishable key is required."
}

Set-VercelEnv "SUPABASE_URL" $supabaseUrl
Set-VercelEnv "SUPABASE_ANON_KEY" $supabaseAnonKey
Set-VercelEnv "SITE_URL" "https://pitchhub-backend.vercel.app"

Write-Host "Deploying PitchHub to Vercel production..."
npx --yes vercel@latest deploy --prod --yes
if ($LASTEXITCODE -ne 0) {
    throw "Vercel deployment failed."
}
