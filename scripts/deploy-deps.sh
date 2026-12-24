#!/bin/sh
# deploy deps declared in a module deps.lst
# usage: deploy-deps.sh <module dir>
# deps.lst line format: <name> <rev>, url comes from the registry
# builtin entries have url "builtin" and are extracted on demand into deps/<name>
# closure walked from the libs deps.lst declares plus their recursive
# DEPS_LIB_DEPS, an unused builtin never pulls its deps in, dedup by name
set -e

SDKDIR=$(cd "$(dirname "$0")/.." && pwd)
MODDIR=$1
REGLIST=$SDKDIR/libs.lst

[ -n "$MODDIR" ] || { echo "usage: deploy-deps.sh <module dir>"; exit 1; }
[ -f "$MODDIR/deps.lst" ] || { echo "no deps.lst in $MODDIR"; exit 1; }

# migrate legacy full .sdk clones to sparse checkout without builtin/
if [ "$(basename "$SDKDIR")" = ".sdk" ] && [ -d "$SDKDIR/builtin" ] && [ -d "$SDKDIR/.git" ]; then
	git -C "$SDKDIR" sparse-checkout set --no-cone /libs.lst /scripts/ /tools/ >/dev/null 2>&1 || true
fi

validate_dep() {
	validate_name=$1
	validate_dir=$2
	validate_meta=$validate_dir/deps.mk

	if [ ! -f "$validate_meta" ]; then
		echo "lib $validate_name has no deps.mk, push it first" >&2
		return 1
	fi
	validate_id=$(sed -n 's/[[:space:]]*$//;s/^[[:space:]]*DEPS_LIB_NAME[[:space:]]*:=[[:space:]]*//p' "$validate_meta")
	if [ "$validate_id" != "$validate_name" ]; then
		echo "id mismatch: declared $validate_name vs $validate_id" >&2
		return 1
	fi
	return 0
}

deploy_builtin() {
	bname=$1
	brev=$2
	bdest=$3
	breg_rev=$4

	if [ -z "$brev" ] || [ "$brev" = "-" ]; then
		brev=$breg_rev
	fi
	[ -n "$brev" ] && [ "$brev" != "-" ] || { echo "no rev for builtin lib: $bname" >&2; exit 1; }

	if [ -d "$bdest" ]; then
		if validate_dep "$bname" "$bdest" 2>/dev/null &&
		   [ -f "$bdest/.kmsdk-rev" ] &&
		   [ "$(cat "$bdest/.kmsdk-rev")" = "$brev" ]; then
			return 0
		fi
	fi

	if ! git -C "$SDKDIR" cat-file -e "${brev}^{commit}" 2>/dev/null; then
		git -C "$SDKDIR" fetch --depth=1 origin "$brev" >/dev/null 2>&1 ||
			git -C "$SDKDIR" fetch origin >/dev/null 2>&1 || true
	fi
	if ! git -C "$SDKDIR" cat-file -e "${brev}^{commit}" 2>/dev/null; then
		echo "cannot find builtin commit $brev for $bname" >&2
		exit 1
	fi

	mkdir -p "$MODDIR/deps"
	tmp=$MODDIR/deps/.${bname}.tmp.$$
	rm -rf "$tmp"
	mkdir -p "$tmp"
	echo "builtin $bname @ $brev"
	if ! git -C "$SDKDIR" archive "$brev" "builtin/$bname" | tar -x -C "$tmp" --strip-components=2; then
		rm -rf "$tmp"
		exit 1
	fi
	printf '%s\n' "$brev" > "$tmp/.kmsdk-rev"
	if ! validate_dep "$bname" "$tmp"; then
		rm -rf "$tmp"
		exit 1
	fi
	if [ -d "$bdest" ]; then
		rm -rf "$bdest"
	fi
	if ! mv "$tmp" "$bdest"; then
		rm -rf "$tmp"
		exit 1
	fi
}

deploy_one() {
	name=$1
	rev=$2
	dest=$MODDIR/deps/$name

	if [ -L "$dest" ] || { [ -e "$dest" ] && [ ! -d "$dest" ]; }; then
		echo "dependency destination is not a directory: $dest" >&2
		exit 1
	fi

	line=$(awk -v n="$name" '!/^#/ && $1==n {print $2" "$3; exit}' "$REGLIST")
	[ -z "$line" ] && { echo "unknown lib in registry: $name"; exit 1; }
	url=${line% *}
	reg_rev=${line#* }

	if [ "$url" = "builtin" ]; then
		deploy_builtin "$name" "$rev" "$dest" "$reg_rev"
		return 0
	fi

	if [ -d "$dest" ]; then
		validate_dep "$name" "$dest" || exit 1
		if [ -n "$rev" ]; then
			if [ ! -e "$dest/.git" ]; then
				echo "cannot verify rev $rev for non-git directory: $dest" >&2
				exit 1
			fi
			cur=$(git -C "$dest" rev-parse HEAD 2>/dev/null || true)
			want=$(git -C "$dest" rev-parse "${rev}^{commit}" 2>/dev/null || true)
			if [ -z "$want" ] || [ "$cur" != "$want" ]; then
				git -C "$dest" fetch origin >/dev/null 2>&1 || true
				git -C "$dest" checkout "$rev" || exit 1
				validate_dep "$name" "$dest" || exit 1
			fi
		fi
		return 0
	fi

	[ -z "$rev" ] && rev=$reg_rev
	mkdir -p "$MODDIR/deps"
	tmp=$MODDIR/deps/.${name}.tmp.$$
	rm -rf "$tmp"
	echo "fetch $name @ $rev"
	if ! git clone "$url" "$tmp"; then
		rm -rf "$tmp"
		exit 1
	fi
	if ! git -C "$tmp" checkout "$rev"; then
		rm -rf "$tmp"
		exit 1
	fi
	if ! validate_dep "$name" "$tmp"; then
		rm -rf "$tmp"
		exit 1
	fi
	if [ -e "$dest" ] || [ -L "$dest" ]; then
		echo "dependency destination already exists: $dest" >&2
		rm -rf "$tmp"
		exit 1
	fi
	if ! mv "$tmp" "$dest"; then
		rm -rf "$tmp"
		exit 1
	fi
}

enqueue() {
	case " $seen " in
	*" $1 "*) return 1 ;;
	esac

	seen="${seen:+$seen }$1"
	queue="${queue:+$queue }$1"
	return 0
}

walk_one() {
	name=$1
	meta=

	if [ -f "$MODDIR/deps/$name/deps.mk" ]; then
		meta=$MODDIR/deps/$name/deps.mk
	elif [ -f "$SDKDIR/builtin/$name/deps.mk" ]; then
		meta=$SDKDIR/builtin/$name/deps.mk
	else
		return 0
	fi

	for dep in $(sed -n 's/^[[:space:]]*DEPS_LIB_DEPS[[:space:]]*:=[[:space:]]*//p' "$meta"); do
		if enqueue "$dep"; then
			deploy_one "$dep" ""
		fi
	done

	return 0
}

queue=
seen=

while read -r name rev _rest || [ -n "$name" ]; do
	[ -z "$name" ] && continue
	case $name in \#*) continue ;; esac
	if enqueue "$name"; then
		deploy_one "$name" "$rev"
	fi
done < "$MODDIR/deps.lst"

while [ -n "$queue" ]; do
	name=${queue%% *}
	case $queue in
	*" "*) queue=${queue#* } ;;
	*) queue= ;;
	esac
	walk_one "$name"
done

echo "deps ok"
