#!/bin/sh
#
# Usage:
#
# lws_ota-manifest.sh <update image> <private JWK Set> <x.com:/path/to/repo/serve/files> [days valid]
#
# Takes various measurements of the update image into a JSON manifest, signs
# the manifest with every key of the JWK Set (eg, one ES512 and one ML-DSA-87
# key), checks the result, then gzips the image and uploads both to the repo.
# The image goes first: uploading the manifest is what releases it.
#
# The manifest is good for [days valid] (default 30) days from now.  Devices
# refuse it after that, so sign the latest update again before then.
#
# The variant name is the leaf part of the cwd.

set -e

if [ $# -lt 3 ] ; then
	echo "Usage: $0 <update image> <private JWK Set> <host:/repo/path/> [days valid]" >&2
	exit 1
fi

IMG=$1
JWKS=$2
REPO=$3
DAYS=${4:-30}

case "$DAYS" in
	''|*[!0-9]*)
		echo "$0: days valid must be a number" >&2
		exit 1
		;;
esac

# the leaf part of the build dir path is the variant name
VAR=`pwd | sed "s/.*\///g" | sed "s/\\///g"`

# the manifest's unixtime is when it was signed: devices take only a newer one
UT=`date +%s`
EXP=`expr $UT + $DAYS \* 86400`
size=`stat -c %s "$IMG"`
hash=`sha512sum "$IMG" | cut -d' ' -f1`
gzimg=$VAR-$UT.img.gz

echo -n "{\"variant\":\"$VAR\",\"path\":\"$gzimg\",\"size\":$size,\"unixtime\":$UT,\"expires\":$EXP,\"sha512\":\"$hash\",\"reset\":true}" | \
	lws-crypto-jws -a -s -k "$JWKS" 2>/dev/null > .manifest.jws.1

# confirm every key's signature is in it, before anything is uploaded

lws-crypto-jws -a -k "$JWKS" < .manifest.jws.1 >/dev/null 2>&1

rm -f .image .image.gz
cp "$IMG" .image
gzip .image
scp .image.gz "root@$REPO$VAR/$gzimg"
scp .manifest.jws.1 "root@$REPO$VAR/manifest.jws"
rm -f .image.gz .manifest.jws.1

echo "Released $VAR $UT, valid until `date -d @$EXP`"
