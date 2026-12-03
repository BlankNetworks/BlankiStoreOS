#!/bin/sh
# Runs inside the pinned Alpine apk-tools v3 build container.
set -eu
export SOURCE_DATE_EPOCH=1
for ipk in /input/*.ipk; do
    work=$(mktemp -d)
    mkdir "$work/root" "$work/control"
    tar -xzOf "$ipk" ./control.tar.gz | tar -xz -C "$work/control"
    tar -xzOf "$ipk" ./data.tar.gz | tar -xz -C "$work/root"
    control="$work/control/control"
    field() { sed -n "s/^$1: //p" "$control"; }
    name=$(field Package)
    arch=$(field Architecture)
    [ "$arch" != all ] || arch=noarch
    version=$(field Version | sed 's/-\([0-9][0-9]*\)$/-r\1/')
    deps=$(field Depends | sed 's/, */ /g')
    apkmeta="$work/root/lib/apk/packages"
    mkdir -p "$apkmeta"
    if [ -s "$work/control/conffiles" ]; then
        cp "$work/control/conffiles" "$apkmeta/$name.conffiles"
        while IFS= read -r path; do
            printf '%s %s\n' "$path" "$(sha256sum "$work/root$path" | cut -d' ' -f1)"
        done < "$work/control/conffiles" > "$apkmeta/$name.conffiles_static"
    fi
    (cd "$work/root" && find . -type f | sed 's,^\.,,' | sort) > "$work/list"
    mv "$work/list" "$apkmeta/$name.list"
    set --
    if [ -f "$work/control/postinst" ]; then
        # APK splits upgrade lifecycle hooks out from install and deinstall.
        for mapping in post-install:postinst post-upgrade:postinst pre-upgrade:prerm pre-deinstall:prerm post-deinstall:postrm; do
            hook=${mapping%:*}
            source=${mapping#*:}
            {
                echo '#!/bin/sh'
                case "$hook" in *-upgrade) echo 'export PKG_UPGRADE=1';; esac
                sed '1d' "$work/control/$source"
            } > "$work/$hook"
            set -- "$@" --script "$hook:$work/$hook"
        done
    fi
    [ -z "$deps" ] || set -- "$@" --info "depends:$deps"
    apk mkpkg --compression deflate:6 --info "name:$name" --info "version:$version" \
        --info "description:$(field Description)" --info "arch:$arch" \
        --info "url:https://github.com/BlankNetworks/BlankiStoreOS" --info "maintainer:BlankNetworks" \
        --files "$work/root" "$@" --output "/output/$name-$version.$arch.apk"
    rm -rf "$work"
done
