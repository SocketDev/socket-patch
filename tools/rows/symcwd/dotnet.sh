#!/bin/sh
# usage: dotnet.sh <work> <real nuget.config> <link nuget.config>
# What real NuGet does with each app/nuget.config a hosted scan wrote
# (under --cwd <real path> and under --cwd <symlink>), for a package that
# only the repository's own feed serves. Builds <work>/base: repo/nuget.config
# (<clear/> and a folder feed, corp), repo/feed/Corp.Only.1.0.0.nupkg and
# repo/app/App.csproj, then restores a fresh copy per row in the .NET SDK
# 8.0 image (dockerd running; HTTPS_PROXY and CA_DIR, the directory that holds the
# proxy's ca-bundle.crt, are passed in).
D=$1; REAL=$2; LINK=$3
mkdir -p "$D/base/repo/app" "$D/base/repo/feed" "$D/pkg/lib/netstandard2.0"
cd "$D/pkg" || exit 1
cat > Corp.Only.nuspec <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata><id>Corp.Only</id><version>1.0.0</version><authors>corp</authors>
  <description>A package that exists on the repository's feed only.</description></metadata>
</package>
XML
: > lib/netstandard2.0/_._
python3 -c "
import zipfile
z = zipfile.ZipFile('../base/repo/feed/Corp.Only.1.0.0.nupkg', 'w', zipfile.ZIP_DEFLATED)
z.write('Corp.Only.nuspec'); z.write('lib/netstandard2.0/_._'); z.close()"
cd "$D/base/repo" || exit 1
printf '<?xml version="1.0" encoding="utf-8"?>\n<configuration>\n  <packageSources>\n    <clear />\n    <add key="corp" value="./feed" />\n  </packageSources>\n</configuration>\n' > nuget.config
printf '<Project Sdk="Microsoft.NET.Sdk">\n  <PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>\n  <ItemGroup><PackageReference Include="Corp.Only" Version="1.0.0" /></ItemGroup>\n</Project>\n' > app/App.csproj
dn() { docker run --rm --network host -e HTTPS_PROXY="$HTTPS_PROXY" -e SSL_CERT_FILE=/ca/ca-bundle.crt -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -e DOTNET_NOLOGO=1 -v "${CA_DIR:?the directory that holds ca-bundle.crt}":/ca:ro -v "$1":/w -w "$2" mcr.microsoft.com/dotnet/sdk:8.0 dotnet restore --no-cache $3 2>&1 | grep -v '^$\|NU1803\|NU1900' | tail -2 | cut -c1-330; }
cp -a "$D/base" "$D/run-before"; echo "### before any scan"; dn "$D/run-before" /w/repo/app
for sp in real link; do
  cp -a "$D/base" "$D/run-$sp"; ln -s /w/repo/app "$D/run-$sp/link"
  case $sp in real) cp "$REAL" "$D/run-$sp/repo/app/nuget.config";; link) cp "$LINK" "$D/run-$sp/repo/app/nuget.config";; esac
  echo "### the file written under --cwd <$sp>, restored in repo/app"; dn "$D/run-$sp" /w/repo/app
  cp -a "$D/run-$sp" "$D/in-$sp"; echo "### the same, restore started inside the link"; dn "$D/in-$sp" /w/link
  cp -a "$D/run-$sp" "$D/out-$sp"; echo "### the same, the project named through the link from outside"; dn "$D/out-$sp" / /w/link/App.csproj
done
