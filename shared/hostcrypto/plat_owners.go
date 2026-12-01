package hostcrypto

import (
	"context"
	"regexp"
	"strings"
)

// The owning package of a library found as a file (Linux only).
//
// The package pass knows which crypto packages are installed; the file
// listing knows where library files are. platOwners joins the two the only
// sound way: it asks the host's own package database which package owns each
// exact path, with the tool the package pass already uses (dpkg-query, rpm or
// apk, in the package pass's order). Nothing is inferred from a file or
// package name. A path two packages claim, a path no package claims, a
// database that cannot be asked, or a collection out of time leaves Package
// empty.
//
// A file's name in the database is not always the name the listing found:
// the listing names the real file (libgnutls.so.30.37.1) but the openssl on
// PATH may be a link, and on a merged-/usr system a package may record
// /lib/x86_64-linux-gnu/libgcrypt.so.20 for a file the listing found under
// /usr/lib. The host therefore expands each path to its candidates: the path,
// its fully resolved form (readlink -f), and its /usr alias in either
// direction, an alias kept only when the host says it is the same file
// (test -ef). Every candidate answers for its own path only.

// platOwnerMax bounds the paths one lookup asks about, and platOwnerArgBytes
// the bytes of their arguments; past either the rest keep no Package.
const (
	platOwnerMax      = 128
	platOwnerArgBytes = 64 << 10
	platOwnerMaxLines = 4000
)

// platOwnerScript takes the library paths as its arguments. It prints
// "c<TAB>path<TAB>candidate" for each candidate of each path, then, from the
// first package database the host has: dpkg "d<TAB><dpkg-query -S line>" and
// "v<TAB>package<TAB>version" for each sole owner; rpm "r<TAB>candidate<TAB>
// name<TAB>version-release" per owner; apk "a<TAB>candidate<TAB>name-version".
// rpm and apk are asked per candidate and stop at the first one owned. A
// derived candidate (a link's target, an alias) holding a line break or a
// glob or escape character is dropped: dpkg-query would read it as a
// pattern, and a line break would split it into a second, unrelated path.
// Exit 127 when the host has none of the three.
const platOwnerScript = `set -f
nl='
'
cands() {
  printf '%s\n' "$1"
  r=$(readlink -f -- "$1" 2>/dev/null) || r=
  [ "$r" = "$1" ] && r=
  case $r in *"$nl"*|*[][*?\\]*) r= ;; esac
  case $r in /*) printf '%s\n' "$r" ;; *) r= ;; esac
  for q in "$1" "$r"; do
    case $q in
      /usr/lib/*|/usr/lib32/*|/usr/lib64/*|/usr/libx32/*|/usr/bin/*|/usr/sbin/*) a=${q#/usr} ;;
      /lib/*|/lib32/*|/lib64/*|/libx32/*|/bin/*|/sbin/*) a=/usr$q ;;
      *) continue ;;
    esac
    case $a in *"$nl"*|*[][*?\\]*) continue ;; esac
    [ "$a" != "$1" ] && [ "$a" != "$r" ] && [ "$a" -ef "$q" ] && printf '%s\n' "$a"
  done
  return 0
}
IFS=$nl
for p do
  for q in $(cands "$p"); do printf 'c\t%s\t%s\n' "$p" "$q"; done
done
if command -v dpkg-query >/dev/null 2>&1; then
  n=$#
  for p do
    for q in $(cands "$p"); do set -- "$@" "$q"; done
  done
  shift "$n"
  s=$(dpkg-query -S "$@" 2>/dev/null | head -n 4000)
  printf '%s\n' "$s" | awk 'NF { print "d\t" $0 }'
  o=$(printf '%s\n' "$s" | awk -F': ' 'NF >= 2 && index($1, ",") == 0 && index($1, " ") == 0 { print $1 }' | sort -u | head -n 256)
  IFS=$nl
  [ -n "$o" ] && dpkg-query -W -f='v\t${binary:Package}\t${Version}\n' -- $o 2>/dev/null
  exit 0
fi
if command -v rpm >/dev/null 2>&1; then
  for p do
    for q in $(cands "$p"); do
      o=$(rpm -qf --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' "$q" 2>/dev/null) || continue
      for l in $o; do printf 'r\t%s\t%s\n' "$q" "$l"; done
      break
    done
  done | head -n 4000
  exit 0
fi
if command -v apk >/dev/null 2>&1; then
  for p do
    for q in $(cands "$p"); do
      o=$(apk info --who-owns "$q" 2>/dev/null) || continue
      case $o in *" is owned by "*) printf 'a\t%s\t%s\n' "$q" "${o##* is owned by }"; break ;; esac
    done
  done | head -n 4000
  exit 0
fi
exit 127`

var platPkgNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$`)

// platOwner is what the database said about one candidate path.
type platOwner struct {
	pkg, version string
}

// platOwnerArgs chooses the paths to ask about: file-sourced libraries with
// a plain absolute path (no glob or escape character, which dpkg-query would
// read as a pattern), each once, within the bounds.
func platOwnerArgs(libs []CryptoLibrary) []string {
	var out []string
	seen := map[string]bool{}
	size := 0
	for _, l := range libs {
		p := l.Path
		if l.Source != "file" || seen[p] || !platAbsPath(p, false) || strings.ContainsAny(p, "*?[]\\") {
			continue
		}
		if len(out) >= platOwnerMax || size+len(p)+1 > platOwnerArgBytes {
			break
		}
		seen[p] = true
		size += len(p) + 1
		out = append(out, p)
	}
	return out
}

// platParseOwners turns platOwnerScript's answer into the owning package of
// each asked path that exactly one package owns.
func platParseOwners(b []byte, asked []string) map[string]platOwner {
	isAsked := map[string]bool{}
	for _, p := range asked {
		isAsked[p] = true
	}
	candOf := map[string][]string{} // candidate -> the asked paths it stands for
	owners := map[string][]platOwner{}
	shared := map[string]bool{}      // candidates more than one package claims
	dpkgOwner := map[string]string{} // candidate -> dpkg's name for its owner
	dpkgVersion := map[string]string{}
	add := func(cand string, o platOwner) {
		for _, have := range owners[cand] {
			if have == o {
				return
			}
		}
		owners[cand] = append(owners[cand], o)
	}
	lines := strings.SplitN(string(b), "\n", 4*platOwnerMaxLines+1)
	for _, line := range lines {
		line = strings.TrimRight(line, "\r")
		tag, rest, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		f := strings.Split(rest, "\t")
		switch tag {
		case "c":
			// A candidate the host derived (a link's target, an alias) is
			// refused when it could be read as a pattern or was split.
			if len(f) == 2 && isAsked[f[0]] && platAbsPath(f[1], false) && !strings.ContainsAny(f[1], "*?[]\\\n") {
				candOf[f[1]] = append(candOf[f[1]], f[0])
			}
		case "d":
			// "pkg: /path", "pkg:arch: /path", "a, b: /path" (two owners),
			// "diversion by x from: /path" (not an owner).
			i := strings.Index(rest, ": /")
			if i <= 0 || strings.HasPrefix(rest, "diversion ") {
				continue
			}
			who, p := rest[:i], rest[i+2:]
			if have, ok := dpkgOwner[p]; strings.ContainsAny(who, ", ") || ok && have != who {
				shared[p] = true
				continue
			}
			dpkgOwner[p] = who
		case "v":
			if len(f) == 2 && platVersionRE.MatchString(f[1]) {
				dpkgVersion[f[0]] = f[1]
			}
		case "r":
			if len(f) == 3 && platPkgNameRE.MatchString(f[1]) && platVersionRE.MatchString(f[2]) {
				add(f[0], platOwner{f[1], f[2]})
			}
		case "a":
			if len(f) == 2 {
				if m := platApkRE.FindStringSubmatch(f[1]); m != nil && platVersionRE.MatchString(m[2]) {
					add(f[0], platOwner{m[1], m[2]})
				}
			}
		}
	}
	for p, who := range dpkgOwner {
		name := who
		if i := strings.IndexByte(name, ':'); i >= 0 {
			name = name[:i] // "libssl3t64:amd64": the package pass says "libssl3t64"
		}
		if !platPkgNameRE.MatchString(name) {
			shared[p] = true // an owner we cannot name: not a guess either
			continue
		}
		add(p, platOwner{name, dpkgVersion[who]})
	}

	// Each asked path takes the one owner all its candidates agree on.
	found := map[string][]platOwner{}
	refused := map[string]bool{}
	for cand, ps := range candOf {
		for _, p := range ps {
			if shared[cand] || len(owners[cand]) > 1 {
				refused[p] = true
			}
			for _, o := range owners[cand] {
				if len(found[p]) == 0 || found[p][0] != o {
					found[p] = append(found[p], o)
				}
			}
		}
	}
	out := map[string]platOwner{}
	for p, os := range found {
		if refused[p] {
			continue
		}
		one := true
		for _, o := range os[1:] {
			if o != os[0] {
				one = false
			}
		}
		if one {
			out[p] = os[0]
		}
	}
	return out
}

// platOwners fills Package (and Version, when the file stated none) on the
// file-sourced libraries the host's package database says one package owns.
// Any failure leaves them as they were: it is extra detail, never a reason to
// call the section partial.
func platOwners(ctx context.Context, c *collection, libs []CryptoLibrary) {
	args := platOwnerArgs(libs)
	if len(args) == 0 || ctx.Err() != nil || (c.budget != nil && c.budget.expired()) {
		return
	}
	out, _, exit, err := platRun(ctx, c.target, platSh(platOwnerScript, args...))
	if err != nil || exit != 0 {
		return
	}
	owners := platParseOwners(out, args)
	for i := range libs {
		l := &libs[i]
		if l.Source != "file" || l.Package != "" {
			continue
		}
		o, ok := owners[l.Path]
		if !ok {
			continue
		}
		l.Package = o.pkg
		if l.Version == "" {
			l.Version = o.version
		}
	}
}
