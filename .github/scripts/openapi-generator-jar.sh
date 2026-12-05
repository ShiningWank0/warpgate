#!/usr/bin/env bash
# Puts the openapi-generator-cli jar where the generator-cli wrapper looks for
# it (`generator-cli.storageDir` in warpgate-web/openapitools.json), so that
# the wrapper uses it instead of downloading it, and checks it against the
# checksum Maven Central publishes for this version.
#
# Used by the workflows, with the jar kept in the Actions cache: Maven Central
# answers 429 when many builds download it at once. Without this file (a local
# build), the wrapper downloads the jar itself, as before.
#
# A jar already in place is only checked. A jar that does not match is
# removed and the script fails.
set -euo pipefail

# The generator version in openapitools.json, and the SHA-1 Maven Central
# publishes for its jar (openapi-generator-cli-7.7.0.jar.sha1; Maven Central
# publishes no SHA-256 for this version). Change both together.
version=7.7.0
sha1=41f26774ba0dbed788613a9c3062ddc6b9fcfdad

base_url=${OPENAPI_GENERATOR_JAR_BASE_URL:-https://repo1.maven.org/maven2/org/openapitools/openapi-generator-cli}
attempts=${OPENAPI_GENERATOR_JAR_ATTEMPTS:-5}
pause=${OPENAPI_GENERATOR_JAR_PAUSE:-20}

web=$(cd "$(dirname "$0")/../../warpgate-web" && pwd)
config_version=$(jq -r '."generator-cli".version' "$web/openapitools.json")
storage=$(jq -r '."generator-cli".storageDir // empty' "$web/openapitools.json")
if [ "$config_version" != "$version" ]; then
    echo "::error::openapitools.json asks for generator $config_version; pin its checksum in $0"
    exit 1
fi
if [ -z "$storage" ]; then
    echo "::error::openapitools.json sets no generator-cli.storageDir"
    exit 1
fi
jar="$web/${storage#./}/$version.jar"

check() {
    local actual
    actual=$(sha1sum "$1" | cut -d' ' -f1)
    if [ "$actual" != "$sha1" ]; then
        echo "::error::$1 has SHA-1 $actual, expected $sha1 (Maven Central's checksum for $version)"
        rm -f "$1"
        return 1
    fi
}

if [ -f "$jar" ]; then
    check "$jar"
    echo "openapi-generator-cli $version: using the jar in place"
else
    mkdir -p "$(dirname "$jar")"
    url="$base_url/$version/openapi-generator-cli-$version.jar"
    partial="$jar.partial"
    for attempt in $(seq 1 "$attempts"); do
        if curl -fsSL --proto '=https,file' --proto-redir '=https' --tlsv1.2 -o "$partial" "$url"; then
            break
        fi
        rm -f "$partial"
        if [ "$attempt" -eq "$attempts" ]; then
            echo "::error::could not download $url after $attempts attempts"
            exit 1
        fi
        echo "Download failed (attempt $attempt of $attempts); retrying in $((pause * attempt)) s"
        sleep $((pause * attempt))
    done
    check "$partial"
    mv "$partial" "$jar"
    echo "openapi-generator-cli $version: downloaded from Maven Central"
fi
echo "openapi-generator-cli $version: SHA-1 $sha1 matches; SHA-256 $(sha256sum "$jar" | cut -d' ' -f1)"
