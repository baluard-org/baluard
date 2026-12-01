#!/usr/bin/env bash
# Seed the personal + work demo vaults into a data directory.
# Usage: scripts/seed-demo.sh <data-dir> [--yes]
#   --yes  remove existing demo vaults without prompting
set -euo pipefail

DATA_DIR="${1:-}"
[ -n "$DATA_DIR" ] || { echo "usage: scripts/seed-demo.sh <data-dir> [--yes]" >&2; exit 2; }
SEED_YES="${2:-}"
export BALUARD_PASSWORD=baluard99

export BALUARD_DATA_DIR="$DATA_DIR"
VAULTS_DIR="$DATA_DIR/vaults"
REGISTRY="$DATA_DIR/registry.json"

PERSONAL_DIR="$VAULTS_DIR/baluard-personal"
WORK_DIR="$VAULTS_DIR/baluard-work"

# Scrub only the two demo slugs from the registry (preserves any other vaults).
scrub_registry() {
	[ -f "$REGISTRY" ] || return 0
	jq 'del(.vaults["baluard-personal"]) | del(.vaults["baluard-work"])
	    | if (.active_vault == "baluard-personal" or .active_vault == "baluard-work")
	      then .active_vault = null else . end' \
		"$REGISTRY" > "$REGISTRY.tmp" && mv "$REGISTRY.tmp" "$REGISTRY"
}

if [ -d "$PERSONAL_DIR" ] || [ -d "$WORK_DIR" ]; then
	echo "Existing demo vault(s) found:"
	[ -d "$PERSONAL_DIR" ] && echo "  - $PERSONAL_DIR"
	[ -d "$WORK_DIR" ]     && echo "  - $WORK_DIR"
	echo ""
	if [ "$SEED_YES" = "--yes" ] || [ ! -t 0 ]; then
		ANSWER=y
	else
		read -r -p "Remove both and seed fresh? [y/N] " ANSWER
	fi
	case "$ANSWER" in
		y|Y)
			rm -rf "$PERSONAL_DIR" "$WORK_DIR"
			scrub_registry
			echo "Removed."
			echo ""
			;;
		*)
			echo "Aborted. Remove the demo vaults manually if needed:"
			echo "  rm -rf \"$PERSONAL_DIR\" \"$WORK_DIR\""
			exit 1
			;;
	esac
fi

# Per-vault baluard wrapper. Set VPATH before calling.
VPATH=""
baluard() { target/release/baluard --vault-path "$VPATH" --direct "$@"; }

# Look up a folder id by name from the current vault's folder list.
map_folder_id() {
	# awk must drain the pipe: an early `exit` closes it and the CLI
	# panics on EPIPE (Rust ignores SIGPIPE).
	baluard folder list | awk -v name="$1" '$0 ~ name && !found { print $1; found = 1 }'
}

# Inject a folder id into a passkey fixture and add it as JSON.
add_passkey() {
	jq --arg fid "$1" '.folder_id = $fid' "scripts/$2" | baluard add json -
}

# Add a signing key entry. Fixtures live under scripts/demo-certs/. The
# chain is one PEM per certificate (leaf first); empty key/pass/exp args
# become null so one helper covers every shape. Derived metadata (subject,
# issuer, fingerprint, expiry) is left null on purpose: the daemon
# recomputes it from the certificates.
add_signing() {
	local name="$1" fid="$2" tags="$3" leaf="$4" ca="$5" key="$6" pass="$7" fmt="$8" exp="$9" notes="${10}"
	local args=(--arg name "$name" --arg fid "$fid" --argjson tags "$tags"
		--arg fmt "$fmt" --arg pass "$pass" --argjson exp "$exp" --arg notes "$notes")
	[ -n "$leaf" ] && args+=(--rawfile leaf "scripts/demo-certs/$leaf") || args+=(--rawfile leaf /dev/null)
	[ -n "$ca" ] && args+=(--rawfile ca "scripts/demo-certs/$ca") || args+=(--rawfile ca /dev/null)
	[ -n "$key" ] && args+=(--rawfile key "scripts/demo-certs/$key") || args+=(--rawfile key /dev/null)
	jq -n "${args[@]}" '{name:$name, folder_id:$fid, tags:$tags, notes:$notes,
		kind:{type:"signingKey", data:{
			private_key:(if $key == "" then null else $key end),
			passphrase:(if $pass == "" then null else $pass end),
			public_key:null,
			certificates:[$leaf, $ca] | map(select(length > 0)),
			key_format:$fmt, expires_at:$exp,
			issuer:null, subject:null, fingerprint:null}}}' \
		| baluard add json - >/dev/null
}

seed_personal() {
	VPATH="$PERSONAL_DIR"
	echo "=== Creating PERSONAL vault at $VPATH ==="
	baluard init --slug baluard-personal --name "Personal" --theme system --lang en --auto-lock 15

	echo ""
	echo "[personal] Creating folders ==="
	baluard folder create "Personal"
	baluard folder create "Finance"
	baluard folder create "Travel"
	baluard folder create "Subscriptions"
	PERSONAL=$(map_folder_id "Personal")
	FINANCE=$(map_folder_id "Finance")
	TRAVEL=$(map_folder_id "Travel")
	SUBS=$(map_folder_id "Subscriptions")
baluard folder create "Health" >/dev/null
baluard folder create "Government" >/dev/null
baluard folder create "Dev" >/dev/null
HEALTH=$(map_folder_id "Health")
GOV=$(map_folder_id "Government")
DEV=$(map_folder_id "Dev")

	echo ""
	echo "[personal] Creating tags ==="
	for tag in personal important mfa backup shared urgent; do
		baluard tag create "$tag"
	done

	echo ""
	echo "[personal] Seeding logins ==="
	baluard add login --name "Gmail" --username "esteban@gmail.com" --password "Gm@1lS3cur3!" --uri "https://mail.google.com" --tags personal,mfa --folder "$PERSONAL"
	baluard add login --name "Netflix" --username "esteban@gmail.com" --password 'N3tfl1x$tream' --uri "https://netflix.com" --tags personal --folder "$SUBS"
	baluard add login --name "Spotify" --username "esteban@gmail.com" --password "Sp0t1fyPl@y" --uri "https://spotify.com" --tags personal --folder "$SUBS"
	baluard add login --name "Amazon" --username "esteban@gmail.com" --password "Am@z0nSh0p!" --uri "https://amazon.com" --tags personal --folder "$PERSONAL"
	baluard add login --name "Instagram" --username "@estebanforge" --password "1nst@Gr@m!" --uri "https://instagram.com" --tags personal --folder "$PERSONAL"
	baluard add login --name "Apple ID" --username "esteban@gmail.com" --password "Appl3ID!2026" --uri "https://appleid.apple.com" --tags personal,mfa --folder "$PERSONAL"

	echo ""
	echo "[personal] Seeding login with passkey ==="
	# Google — passkey-only login (no password), iPhone 16 Pro
	add_passkey "$PERSONAL" demo-google-passkey.json

	echo ""
	echo "[personal] Seeding browser-extension test logins ==="
	# Public practice sites for safe extension autofill testing.
	baluard add login --name "VBSca Login Practice" --username "student" --password "Password123" --uri "http://vbsca.ca/login/login.asp" --notes "Classic ASP practice login form." --tags personal --folder "$PERSONAL"
	baluard add login --name "Practice Test Automation" --username "student" --password "Password123" --uri "https://practicetestautomation.com/practice-test-login/" --notes "Public login practice page." --tags personal --folder "$PERSONAL"
	baluard add login --name "scheb 2FA Demo" --username "user1" --password "test" --uri "https://2fa.scheb.de/login" --totp-uri "otpauth://totp/BaluardTest:scheb-2fa?secret=JBSWY3DPEHPK3PXP&issuer=scheb-2fa&digits=6&period=30" --notes "Two-factor practice site. TOTP secret is a sample (RFC test vector); re-register on the site to bind the real one." --tags personal,mfa --folder "$PERSONAL"

	echo ""
	echo "[personal] Seeding cards ==="
	baluard add card --name "Visa Platinum" --cardholder-name "Esteban Forge" --brand "Visa" --number "4532123456789012" --exp-month "09" --exp-year "2028" --code "123" --tags personal,important --folder "$FINANCE"
	baluard add card --name "Amex Gold" --cardholder-name "Esteban Forge" --brand "American Express" --number "378282246310005" --exp-month "12" --exp-year "2029" --code "7890" --notes "Travel rewards card" --tags personal --folder "$TRAVEL"

	echo ""
	echo "[personal] Seeding secure notes ==="
	baluard add note --name "WiFi Password - Home" --notes 'HomeNetwork$_2026!' --tags personal --folder "$PERSONAL"
	baluard add note --name "Garage Door Code" --notes "4521" --tags personal --folder "$PERSONAL"
	baluard add note --name "Safety Deposit Box" --notes $'Bank: Chase Downtown\nBox: #417\nKey: green tag in desk drawer' --tags personal,important --folder "$PERSONAL"
	baluard add note --name "Email Aliases" --notes $'personal: esteban@gmail.com\nwork: esteban@actitud.xyz\nbilling: billing@actitud.xyz' --tags shared --folder "$PERSONAL"

	echo ""
	echo "[personal] Seeding identity ==="
	baluard add identity --name "Esteban Forge" --title "Mr" --first-name "Esteban" --last-name "Forge" --username "estebanforge" --email "esteban@gmail.com" --phone "+1-555-0142" --address1 "742 Innovation Drive" --city "San Francisco" --state "CA" --postal-code "94105" --country "US" --tags personal,important --folder "$PERSONAL"

	echo ""
	echo "[personal] Seeding bank accounts ==="
	baluard add bank --name "Chase Checking" --bank-name "JPMorgan Chase" --name-on-account "Esteban Forge" --account-type "Checking" --account-number "123456789" --routing-number "021000021" --swift-code "CHASUS33" --tags personal --folder "$FINANCE"
	baluard add bank --name "Chase Savings" --bank-name "JPMorgan Chase" --name-on-account "Esteban Forge" --account-type "Savings" --account-number "987654321" --routing-number "021000021" --tags personal --folder "$FINANCE"

	echo ""
	echo "[personal] Seeding driver license ==="
	baluard add license --name "CA Driver License" --first-name "Esteban" --last-name "Forge" --date-of-birth "1990-06-15" --license-number "F1234567" --issuing-country "US" --issuing-state "CA" --issue-date "2018-03-20" --expiration-date "2028-03-20" --tags personal,important --folder "$PERSONAL"

	echo ""
	echo "[personal] Seeding passport ==="
	baluard add passport --name "US Passport" --surname "Forge" --given-name "Esteban" --date-of-birth "1990-06-15" --sex "M" --birth-place "San Francisco" --nationality "US" --passport-number "P12345678" --issuing-country "US" --issue-date "2022-01-15" --expiration-date "2032-01-14" --tags personal,important --folder "$TRAVEL"

	echo ""
	echo "[personal] Seeding national ID ==="
	baluard add note --name "Chile Carnet de Identidad" --notes $'RUN/RUT: 16.543.210-4\nTipo: Cédula de Identidad\nNombres: Esteban Andrés\nApellidos: Forge Muñoz\nSexo: M\nFecha de nacimiento: 1990-06-15\nNacionalidad: Chilena\nFecha de emisión: 2021-08-10\nFecha de vencimiento: 2031-08-10\nNúmero de documento: A12345678' --tags personal,important --folder "$PERSONAL"
baluard add login --name "YouTube" --username "esteban@gmail.com" --password "Y0uTub3Pl@y!" --uri "https://youtube.com" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "GitHub" --username "estebanforge" --password "GhT0k3n#2026" --uri "https://github.com" --totp-uri "otpauth://totp/BaluardTest:github?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6&period=30" --tags personal,mfa --folder "$PERSONAL" >/dev/null
baluard add login --name "GitLab" --username "estebanforge" --password "GlL@b#2026" --uri "https://gitlab.com" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "X (Twitter)" --username "@estebanforge" --password "XTw1tt3r!" --uri "https://x.com" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "LinkedIn" --username "esteban@gmail.com" --password "L1nk3dIn$" --uri "https://linkedin.com" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "Reddit" --username "u/estebanforge" --password "R3dd1tP@ss" --uri "https://reddit.com" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "Steam" --username "estebanforge" --password "St3@mG@ming" --uri "https://store.steampowered.com" --totp-uri "otpauth://totp/BaluardTest:steam?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Steam&digits=6&period=30" --tags personal,mfa --folder "$PERSONAL" >/dev/null
baluard add login --name "Epic Games" --username "estebanforge" --password "Ep1cG@mes!" --uri "https://store.epicgames.com" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "HBO Max" --username "esteban@gmail.com" --password "HB0M@xStr3am" --uri "https://max.com" --tags personal --folder "$SUBS" >/dev/null
baluard add login --name "Disney+" --username "esteban@gmail.com" --password "D1sn3y+Plus" --uri "https://disneyplus.com" --tags personal --folder "$SUBS" >/dev/null
baluard add login --name "Mercado Libre" --username "esteban@gmail.com" --password "M3rc@d0L1br3" --uri "https://mercadolibre.cl" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "Falabella" --username "esteban@gmail.com" --password "F@l@b3ll@CL" --uri "https://falabella.com" --tags personal --folder "$PERSONAL" >/dev/null
cat <<'JSON' | baluard add json - >/dev/null
{
  "name": "Insurance Portal",
  "folder_id": null,
  "kind": { "type": "login", "data": {
"username": "esteban@gmail.com",
"password": "1nsur@nc3P0rtal",
"uris": [{ "uri": "https://insurance.example.com", "match_strategy": "domain" }],
"custom_fields": [
  { "name": "Policy Number", "value": "POL-88431-CL", "field_type": "Text" },
  { "name": "Agent Code", "value": "AG-2209", "field_type": "Hidden" },
  { "name": "Auto Renew", "value": "true", "field_type": "Boolean" }
]
  } },
  "notes": "Second custom-fields demo entry."
}
JSON
cat <<'JSON' | baluard add json - >/dev/null
{
  "name": "Cloud Console",
  "folder_id": null,
  "kind": { "type": "login", "data": {
"username": "esteban@actitud.xyz",
"password": "Cl0udC0ns0l3!",
"uris": [{ "uri": "https://console.example.cloud", "match_strategy": "domain" }],
"custom_fields": [
  { "name": "Project ID", "value": "actitud-prod-4411", "field_type": "Text" },
  { "name": "Billing Alert", "value": "false", "field_type": "Boolean" },
  { "name": "Root Token", "value": "tok_9f8e7d6c5b4a", "field_type": "Hidden" }
]
  } }
}
JSON
baluard add card --name "Mastercard Travel" --cardholder-name "Esteban Forge" --brand "Mastercard" --number "5412751234567890" --exp-month "07" --exp-year "2029" --code "321" --tags personal --folder "$TRAVEL" >/dev/null
baluard add card --name "Cencosud" --cardholder-name "Esteban Forge" --brand "Mastercard" --number "5287109988776655" --exp-month "03" --exp-year "2027" --code "654" --tags personal --folder "$FINANCE" >/dev/null
baluard add note --name "Router Admin" --notes $'Admin: admin\nPass: R0ut3r$_2026!\nIP: 192.168.10.1' --tags personal --folder "$PERSONAL" >/dev/null
baluard add note --name "NAS Recovery" --notes $'Model: Synology DS920+\nAdmin URL: https://nas.home.local:5001\nRecovery key envelope in safety deposit box' --tags personal,backup --folder "$PERSONAL" >/dev/null
baluard add note --name "Car Documents" --notes $'Patente: FKXZ-4471\nSeguro: SURA full + asistencia\nVencimiento revisión técnica: 2027-03' --tags personal --folder "$PERSONAL" >/dev/null
baluard add bank --name "Banco Estado CuentaRUT" --bank-name "BancoEstado" --name-on-account "Esteban Forge" --account-type "Checking" --account-number "99123456" --routing-number "0009" --tags personal --folder "$FINANCE" >/dev/null
baluard add bank --name "Interactive Brokers" --bank-name "IBKR" --name-on-account "Esteban Forge" --account-type "Investment" --account-number "U7788123" --routing-number "021000021" --swift-code "IBKRUS33" --tags personal,important --folder "$FINANCE" >/dev/null
baluard add ssh-key --name "Home Server Key" --public-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEstebanForgeHomeServer2026" --fingerprint "SHA256:rT5wZ8xK2mN4pQ7vB1cL9dH3jF6gS0aY8uE2iO5pW4qX" --tags personal --folder "$PERSONAL" >/dev/null
baluard add license --name "CLP Boating License" --first-name "Esteban" --last-name "Forge" --date-of-birth "1990-06-15" --license-number "B9876543" --issuing-country "CL" --issue-date "2021-11-05" --expiration-date "2031-11-04" --tags personal --folder "$TRAVEL" >/dev/null
baluard add login --name "ClaveÚnica" --username "estebanforge" --password "Cl@veUn1c@2026" --uri "https://claveunica.gob.cl" --totp-uri "otpauth://totp/BaluardTest:claveunica?secret=JBSWY3DPEHPK3PXP&issuer=ClaveUnica&digits=6&period=30" --tags personal,mfa --folder "$GOV" >/dev/null
baluard add login --name "SII" --username "16654321-9" --password "S11@Contribuyente" --uri "https://www.sii.cl" --totp-uri "otpauth://totp/BaluardTest:sii?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=SII&digits=6&period=30" --tags personal,mfa --folder "$GOV" >/dev/null
baluard add login --name "Registro Civil" --username "estebanforge" --password "R3g1str0C1v1l" --uri "https://www.registrocivil.cl" --tags personal --folder "$GOV" >/dev/null
baluard add login --name "Fonasa" --username "estebanforge" --password "F0n@s@Salud" --uri "https://www.fonasa.cl" --tags personal --folder "$HEALTH" >/dev/null
baluard add login --name "Salcobrand" --username "esteban@gmail.com" --password "S@lc0br@nd" --uri "https://www.salcobrand.cl" --tags personal,health --folder "$HEALTH" >/dev/null
baluard add login --name "Medical Records Portal" --username "estebanforge" --password "M3d1c@lR3c0rds" --uri "https://health.example.com" --tags personal,health --folder "$HEALTH" >/dev/null
baluard add login --name "Enel Distribución" --username "estebanforge" --password "3n3l3n3rg1a" --uri "https://www.eneldistribucion.cl" --totp-uri "otpauth://totp/BaluardTest:enel?secret=MFRGGZDFMZTWQ2LK&issuer=Enel&digits=6&period=30" --tags personal,mfa --folder "$PERSONAL" >/dev/null
baluard add login --name "Aguas Andinas" --username "estebanforge" --password "@g0@nd1n@s" --uri "https://www.aguasandinas.cl" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "VTR" --username "esteban@gmail.com" --password "VTR1nt3rn3t" --uri "https://vtr.com" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "Duolingo" --username "esteban@gmail.com" --password "Du0l1ng0+2026" --uri "https://duolingo.com" --totp-uri "otpauth://totp/BaluardTest:duolingo?secret=MZXW6YTBOI======&issuer=Duolingo&digits=6&period=30" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "Coursera" --username "esteban@gmail.com" --password "C0urs3r@Learn" --uri "https://coursera.org" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "Notion" --username "esteban@actitud.xyz" --password "N0t10nW0rks!" --uri "https://notion.so" --tags personal --folder "$DEV" >/dev/null
baluard add login --name "Docker Hub" --username "estebanforge" --password "D0ck3rH0b#26" --uri "https://hub.docker.com" --totp-uri "otpauth://totp/BaluardTest:dockerhub?secret=MZXW633PNVWXKzM=&issuer=DockerHub&digits=6&period=30" --tags personal,mfa --folder "$DEV" >/dev/null
baluard add login --name "npm" --username "estebanforge" --password "NPMt0k3n#26" --uri "https://npmjs.com" --totp-uri "otpauth://totp/BaluardTest:npm?secret=NBSWY3DP&issuer=npm&digits=6&period=30" --tags personal,mfa --folder "$DEV" >/dev/null
baluard add login --name "Hetzner" --username "estebanforge" --password "H3tznerCl0ud" --uri "https://console.hetzner.cloud" --tags personal --folder "$DEV" >/dev/null
baluard add login --name "Dropbox" --username "esteban@gmail.com" --password "Dr0pb0xB@ckup" --uri "https://dropbox.com" --tags personal,backup --folder "$DEV" >/dev/null
baluard add login --name "Condominio Portal" --username "estebanforge" --password "C0nd0m1n10P0rtal" --uri "https://portal.condominio.cl" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "Gimnasio SmartFit" --username "estebanforge" --password "Sm@rtF1tGym" --uri "https://smartfit.cl" --tags personal,health --folder "$HEALTH" >/dev/null
baluard add login --name "Aerolíneas Punta Arenas" --username "estebanforge" --password "Punt@@r3n@s" --uri "https://example.com" --tags personal,travel --folder "$TRAVEL" >/dev/null
baluard add login --name "Uber" --username "esteban@gmail.com" --password "Ub3rR1d3s!" --uri "https://uber.com" --tags personal --folder "$PERSONAL" >/dev/null
baluard add login --name "Spotify Family" --username "familia@gmail.com" --password "Sp0t1fyF@m" --uri "https://spotify.com" --tags personal,shared --folder "$SUBS" >/dev/null
baluard add login --name "iCloud Mail Alias" --username "esteban@icloud.com" --password "1Cl0ud@l1@s" --uri "https://icloud.com" --tags personal --folder "$PERSONAL" >/dev/null
cat <<'JSON' | baluard add json - >/dev/null
{ "name": "Isapre Colmena", "folder_id": null, "kind": { "type": "login", "data": {
  "username": "estebanforge", "password": "Is@pr3C0lm3n@",
  "uris": [{ "uri": "https://colmena.cl", "match_strategy": "domain" }],
  "custom_fields": [
{ "name": "N° Contrato", "value": "COL-556677", "field_type": "Text" },
{ "name": "Código Agente", "value": "AG-8899", "field_type": "Hidden" },
{ "name": "Primas al Día", "value": "true", "field_type": "Boolean" } ] } } }
JSON
cat <<'JSON' | baluard add json - >/dev/null
{ "name": "Portal de Impuestos", "folder_id": null, "kind": { "type": "login", "data": {
  "username": "16654321-9", "password": "P0rt@l1mpu3st0s",
  "uris": [{ "uri": "https://tax.example.com", "match_strategy": "domain" }],
  "custom_fields": [
{ "name": "Rol Avalúo", "value": "RO-4471-9", "field_type": "Text" },
{ "name": "PIN Caja", "value": "778899", "field_type": "Hidden" },
{ "name": "Declaración F22 Enviada", "value": "true", "field_type": "Boolean" } ] } } }
JSON
cat <<'JSON' | baluard add json - >/dev/null
{ "name": "Enel Facturación", "folder_id": null, "kind": { "type": "login", "data": {
  "username": "estebanforge", "password": "F@ctur@3n3l",
  "uris": [{ "uri": "https://factura.enel.cl", "match_strategy": "domain" }],
  "custom_fields": [
{ "name": "N° Cliente", "value": "CLI-998877", "field_type": "Text" },
{ "name": "NIS", "value": "NIS-331122", "field_type": "Text" },
{ "name": "Boleta Digital", "value": "true", "field_type": "Boolean" } ] } } }
JSON
cat <<'JSON' | baluard add json - >/dev/null
{ "name": "Gimnasio Membresía", "folder_id": null, "kind": { "type": "login", "data": {
  "username": "estebanforge", "password": "M3mbr3s1@Gym",
  "uris": [{ "uri": "https://gym.example.com", "match_strategy": "domain" }],
  "custom_fields": [
{ "name": "N° Socio", "value": "SOC-77123", "field_type": "Text" },
{ "name": "Casillero", "value": "B-42", "field_type": "Text" },
{ "name": "Congelada", "value": "false", "field_type": "Boolean" } ] } } }
JSON
cat <<'JSON' | baluard add json - >/dev/null
{ "name": "Garantías Extendidas", "folder_id": null, "kind": { "type": "login", "data": {
  "username": "esteban@gmail.com", "password": "G@r@nt1@sP0rtal",
  "uris": [{ "uri": "https://warranty.example.com", "match_strategy": "domain" }],
  "custom_fields": [
{ "name": "TV LG Garantía", "value": "LG-2026-8871", "field_type": "Text" },
{ "name": "Lavadora Garantía", "value": "SAM-2027-4412", "field_type": "Text" } ] } } }
JSON
cat <<'JSON' | baluard add json - >/dev/null
{ "name": "Farmacia Salcobrand Club", "folder_id": null, "kind": { "type": "login", "data": {
  "username": "esteban@gmail.com", "password": "ClubS@lc0",
  "uris": [{ "uri": "https://club.salcobrand.cl", "match_strategy": "domain" }],
  "custom_fields": [
{ "name": "N° Socio Club", "value": "SB-338812", "field_type": "Text" },
{ "name": "Puntos Acumulados", "value": "4820", "field_type": "Text" },
{ "name": "Descuento Automático", "value": "true", "field_type": "Boolean" } ] } } }
JSON
baluard add card --name "Visa Débito BancoEstado" --cardholder-name "Esteban Forge" --brand "Visa" --number "4051888888881234" --exp-month "11" --exp-year "2028" --code "812" --tags personal --folder "$FINANCE" >/dev/null
baluard add card --name "Amex CL" --cardholder-name "Esteban Forge" --brand "American Express" --number "374588899900111" --exp-month "09" --exp-year "2029" --code "1234" --tags personal --folder "$FINANCE" >/dev/null
baluard add card --name "Virtual Card Dev" --cardholder-name "E. Forge" --brand "Visa" --number "4917661122334455" --exp-month "01" --exp-year "2027" --code "999" --notes "Single-use dev subscriptions card" --tags personal --folder "$FINANCE" >/dev/null
baluard add card --name "Copec Card" --cardholder-name "Esteban Forge" --brand "Mastercard" --number "5512340987654321" --exp-month "05" --exp-year "2028" --code "445" --tags personal --folder "$TRAVEL" >/dev/null
baluard add note --name "Office WiFi" --notes $'SSID: ACTITUD-WIFI\nPass: 0ff1c3W1F1$_2026' --tags personal,shared --folder "$PERSONAL" >/dev/null
baluard add note --name "House Alarm Code" --notes "Alarm: 7788\nPanic: 9900\nCompany: Chile Alarmas +56 600 555 0101" --tags personal,important --folder "$PERSONAL" >/dev/null
baluard add note --name "Software License Keys" --notes $'JetBrains: JB-2026-A1B2C3\nWindows 11 Pro: W11P-9988-X7Y6\nSublime: SL-5544-B3B4' --tags personal,backup --folder "$DEV" >/dev/null
baluard add note --name "Warranty Records" --notes $'LG TV: vence 2026-12\nSamsung Lavadora: vence 2027-06\nMicroondas: sin garantía' --tags personal --folder "$PERSONAL" >/dev/null
baluard add note --name "Subscriptions List" --notes $'Netflix 4K: $19.990/mes\nSpotify Family: $14.990/mes\nHBO Max: $11.990/mes\nDisney+: $11.990/mes\niCloud 2TB: $10.900/mes' --tags personal --folder "$SUBS" >/dev/null
baluard add note --name "Emergency Contacts" --notes $'SURA Seguros: +56 600 400 2000\nAsistencia hogar: +56 600 300 1000\nBomberos: 132\nAmbulancia: 131' --tags personal,important --folder "$PERSONAL" >/dev/null
baluard add note --name "Passport Renewal Checklist" --notes $'1. Certificado de nacimiento\n2. Foto fondo blanco\n3. Pago $86.800\n4. Agendar en registrocivil.cl' --tags personal,travel --folder "$TRAVEL" >/dev/null
baluard add note --name "Seed Backup Locations" --notes $'Copia 1: caja de seguridad Chase\nCopia 2: sobre en casa (librería)\nCopia 3: Drive cifrado' --tags personal,backup,important --folder "$PERSONAL" >/dev/null
baluard add note --name "Bike Info" --notes $'Trek Marlin 7\nN° serie: WTU-9912-K888\nCandado: Kryptonite code 4411' --tags personal --folder "$PERSONAL" >/dev/null
baluard add note --name "Streaming PINs" --notes $'Netflix perfil E: 4471\nDisney+: 8899\nPrime Video: 2210' --tags personal,shared --folder "$SUBS" >/dev/null
baluard add note --name "Red Médica Info" --notes $'Red: Clínica Las Condes\nMédico cabecera: Dra. Soto\nTel. hora: +56 600 500 3000' --tags personal,health --folder "$HEALTH" >/dev/null
baluard add bank --name "Santander Cuenta Corriente" --bank-name "Santander" --name-on-account "Esteban Forge" --account-type "Checking" --account-number "77123999" --routing-number "018" --swift-code "BSCHCLRM" --tags personal --folder "$FINANCE" >/dev/null
baluard add bank --name "BCI Cuenta Vista" --bank-name "BCI" --name-on-account "Esteban Forge" --account-type "Savings" --account-number "55011223" --routing-number "028" --tags personal --folder "$FINANCE" >/dev/null
baluard add bank --name "Tenpo" --bank-name "Tenpo Labs" --name-on-account "Esteban Forge" --account-type "Prepaid" --account-number "TP-99881" --routing-number "0000" --tags personal --folder "$FINANCE" >/dev/null
baluard add ssh-key --name "Git Server Key" --public-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEstebanForgeGitServer2026" --fingerprint "SHA256:gH1jK2lM3nN4oO5pP6qQ7rR8sS9tT0uU1vV2wW3xX4" --tags personal --folder "$DEV" >/dev/null
baluard add ssh-key --name "Raspberry Pi Key" --public-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEstebanForgeRasPi2026" --fingerprint "SHA256:yY2zZ3aA4bB5cC6dD7eE8fF9gG0hH1iI2jJ3kK4lL5mM" --tags personal --folder "$DEV" >/dev/null
baluard add ssh-key --name "Backup Server Key" --public-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEstebanForgeBackup2026" --fingerprint "SHA256:nN6oO7pP8qQ9rR0sS1tT2uU3vV4wW5xX6yY7zZ8aA9" --tags personal,backup --folder "$DEV" >/dev/null
baluard add identity --name "Esteban Forge (Work)" --title "Mr" --first-name "Esteban Andrés" --last-name "Forge Muñoz" --username "eforge" --email "e.forge@actitud.xyz" --phone "+56 9 5555 0180" --address1 "Av. Providencia 1234" --city "Santiago" --state "RM" --postal-code "7500000" --country "CL" --tags personal,shared --folder "$PERSONAL" >/dev/null
baluard add license --name "CL Motorcycle License" --first-name "Esteban" --last-name "Forge" --date-of-birth "1990-06-15" --license-number "C5588991" --issuing-country "CL" --issue-date "2023-05-12" --expiration-date "2033-05-11" --tags personal --folder "$PERSONAL" >/dev/null
baluard add passport --name "US Passport (Expired)" --surname "Forge" --given-name "Esteban" --date-of-birth "1990-06-15" --sex "M" --birth-place "San Francisco" --nationality "US" --passport-number "P09876543" --issuing-country "US" --issue-date "2013-02-10" --expiration-date "2023-02-09" --notes "Expired — kept for records" --tags personal,backup --folder "$TRAVEL" >/dev/null

	echo ""
	echo "[personal] Seeding signing keys & certificates ==="
	add_signing "Baluard Release 2026" "$DEV" '["important","backup"]' \
		release-leaf.pem release-ca.pem release-key.pem demo-release-2026 pem null \
		"Code-signing chain (leaf + intermediate) for release artifacts."
	add_signing "VPN Client Certificate (expired)" "$PERSONAL" '["personal"]' \
		vpn-client.pem "" "" "" pem null \
		"Long-expired client cert, kept to demo the red badge."
	add_signing "Demo OpenPGP Key" "$DEV" '["personal"]' \
		"" "" openpgp-key.asc "" openPgp 1809651200 \
		"Fixture armor, not a real key. OpenPGP metadata is user-entered."

	echo ""
	echo "[personal] Committing seeded data to git ==="
	baluard sync commit
}

seed_work() {
	VPATH="$WORK_DIR"
	echo ""
	echo "=== Creating WORK vault at $VPATH ==="
	baluard init --slug baluard-work --name "Work" --theme system --lang en --auto-lock 15

	echo ""
	echo "[work] Creating folders ==="
	baluard folder create "Work"
	baluard folder create "Infrastructure"
	baluard folder create "Finance"
	baluard folder create "Clients"
	WORK=$(map_folder_id "Work")
	INFRA=$(map_folder_id "Infrastructure")
	FINANCE=$(map_folder_id "Finance")
	CLIENTS=$(map_folder_id "Clients")

	echo ""
	echo "[work] Creating tags ==="
	for tag in work team api-key production staging important shared; do
		baluard tag create "$tag"
	done

	echo ""
	echo "[work] Seeding logins ==="
	baluard add login --name "GitLab" --username "esteban" --password "gl-pat-xxxxxxxxxxxx" --uri "https://gitlab.com" --tags api-key --folder "$WORK"
	baluard add login --name "Vercel" --username "esteban@actitud.xyz" --password "V3rc3lD3pl0y!" --uri "https://vercel.com" --tags work,api-key --folder "$WORK"
	baluard add login --name "Cloudflare" --username "admin@actitud.xyz" --password "CF_R@y_ID!2026" --uri "https://dash.cloudflare.com" --tags production --folder "$INFRA"
	baluard add login --name "Linear" --username "esteban@actitud.xyz" --password "L1n3@rPlan!" --uri "https://linear.app" --tags work --folder "$WORK"
	baluard add login --name "Slack" --username "esteban@actitud.xyz" --password "Sl@ckW0rk!" --uri "https://slack.com" --tags work,team --folder "$WORK"
	baluard add login --name "Acme Corp Staging" --username "admin@acme.test" --password "@cm3St@g1ng!" --uri "https://staging.acme.test" --notes "Client portal admin" --tags work,shared --folder "$CLIENTS"

	echo ""
	echo "[work] Seeding logins with passkeys ==="
	# GitHub — password + passkey (YubiKey 5C NFC)
	add_passkey "$WORK" demo-github-passkey.json
	# AWS — password + TOTP + 2 passkeys (YubiKey 5Ci + Touch ID)
	add_passkey "$INFRA" demo-aws-passkey.json
	# Figma — imported passkey (missing private key, Bitwarden import)
	add_passkey "$WORK" demo-figma-passkey.json

	echo ""
	echo "[work] Seeding browser-extension test logins ==="
	# Public practice sites for safe extension autofill testing.
	baluard add login --name "VBSca Login Practice" --username "student" --password "Password123" --uri "http://vbsca.ca/login/login.asp" --notes "Classic ASP practice login form." --tags work --folder "$WORK"
	baluard add login --name "Practice Test Automation" --username "student" --password "Password123" --uri "https://practicetestautomation.com/practice-test-login/" --notes "Public login practice page." --tags work --folder "$WORK"
	baluard add login --name "scheb 2FA Demo" --username "user1" --password "test" --uri "https://2fa.scheb.de/login" --totp-uri "otpauth://totp/BaluardTest:scheb-2fa?secret=JBSWY3DPEHPK3PXP&issuer=scheb-2fa&digits=6&period=30" --notes "Two-factor practice site. TOTP secret is a sample (RFC test vector); re-register on the site to bind the real one." --tags work,mfa --folder "$WORK"

	echo ""
	echo "[work] Seeding card ==="
	baluard add card --name "Mastercard Business" --cardholder-name "Esteban Forge" --brand "Mastercard" --number "5412345678901234" --exp-month "03" --exp-year "2027" --code "456" --tags work --folder "$FINANCE"

	echo ""
	echo "[work] Seeding secure notes ==="
	baluard add note --name "Server Recovery Codes" --notes $'BACKUP-1: A3F8-B7C2-D9E1\nBACKUP-2: K4M6-P8R2-T5W9\nBACKUP-3: X1Y3-Z5A7-B9C1' --tags important,backup --folder "$INFRA"
	baluard add note --name "Deploy Runbook" --notes $'1. ssh prod-app-01\n2. cd /srv/app\n3. ./deploy.sh staging\n4. watch logs: journalctl -u app -f' --tags production --folder "$INFRA"

	echo ""
	echo "[work] Seeding identity ==="
	baluard add identity --name "Business Contact" --title "Mr" --first-name "Esteban" --last-name "Forge" --company "Actitud Studio" --email "info@actitud.xyz" --phone "+1-555-0143" --address1 "742 Innovation Drive" --city "San Francisco" --state "CA" --postal-code "94105" --country "US" --tags work,shared --folder "$WORK"

	echo ""
	echo "[work] Seeding SSH keys ==="
	baluard add ssh-key --name "GitHub SSH Key" --public-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEstebanForgeGitHub2026" --fingerprint "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8" --tags important,api-key --folder "$INFRA"
	baluard add ssh-key --name "Production Server" --public-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEstebanForgeProd2026" --fingerprint "SHA256:pB9R3k7mWQ2vX4yN8tL6jK5hG0dF1sA3cE7uM9wR2iO" --tags production,important --folder "$INFRA"
	baluard add ssh-key --name "Staging Deploy Key" --public-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEstebanForgeStaging2026" --fingerprint "SHA256:qR4tY7uW0vX2zN5bA8cD6eF3gH1iJ9kL0mO3pS6wU2xT" --notes "Read-only deploy key for staging" --tags staging --folder "$INFRA"

	echo ""
	echo "[work] Seeding signing keys & certificates ==="
	add_signing "TLS Certificate - actitud.xyz" "$INFRA" '["production","important"]' \
		tls-leaf.pem tls-ca.pem tls-key.pem demo-release-2026 pem null \
		"Wildcard leaf + TLS intermediate for the public site."
	add_signing "staging.acme.test Certificate" "$INFRA" '["staging"]' \
		staging.pem "" "" "" pem null \
		"Expires within days; demo of the amber renewal badge."
	add_signing "Baluard Platform Distribution 2026" "$INFRA" '["important"]' \
		work-leaf.pem release-ca.pem work-key.pem demo-release-2026 pem null \
		"Platform distribution signing chain (leaf + intermediate)."

	echo ""
	echo "[work] Seeding bank accounts ==="
	baluard add bank --name "Business Account" --bank-name "Silicon Valley Bank" --name-on-account "Actitud Studio LLC" --account-type "Business Checking" --account-number "456789123" --routing-number "121000248" --swift-code "SVBKUS6S" --notes "Business operating account" --tags work --folder "$FINANCE"
	baluard add bank --name "Banco de Chile Cuenta Corriente" --bank-name "Banco de Chile" --name-on-account "Esteban Forge Muñoz" --account-type "Cuenta Corriente" --account-number "12345678" --routing-number "0001" --swift-code "BCHICLRM" --tags work --folder "$FINANCE"

	echo ""
	echo "[work] Seeding national ID (empresa) ==="
	baluard add note --name "Chile RUT (Empresa)" --notes $'RUT: 76.321.456-K\nRazón social: Actitud Studio SpA\nTipo entidad: Sociedad por Acciones\nActividad: Desarrollo de software\nFecha de inicio: 2023-03-15\nSII: Registro Vigente' --tags work,important --folder "$WORK"

	echo ""
	echo "[work] Committing seeded data to git ==="
	baluard sync commit
}

seed_personal
seed_work

echo ""
echo "=== Demo vaults seeded ==="
echo "  Personal: $PERSONAL_DIR"
echo "  Work:     $WORK_DIR"
echo "  Password (both): baluard99"
echo ""
echo "  Personal vault:"
echo "    Logins:        10 (incl. 1 passkey login + 3 extension-test logins)"
echo "    Cards:         2"
echo "    Notes:         5  (incl. 1 Carnet)"
echo "    Identities:    1"
echo "    Bank Accounts: 2"
echo "    Signing Keys:  3 (incl. 1 expired-badge demo)"
echo "    Licenses:      1"
echo "    Passports:     1"
echo "    Folders: Personal, Finance, Travel, Subscriptions"
echo "    Tags:    personal, important, mfa, backup, shared, urgent"
echo ""
echo "  Work vault:"
echo "    Logins:        12 (incl. 3 passkey logins + 3 extension-test logins)"
echo "    Cards:         1"
echo "    Notes:         3"
echo "    Identities:    1"
echo "    SSH Keys:      3"
echo "    Signing Keys:  3 (incl. 1 renewal-badge demo)"
echo "    Bank Accounts: 2  (incl. 1 Chilean)"
echo "    Folders: Work, Infrastructure, Finance, Clients"
echo "    Tags:    work, team, api-key, production, staging, important, shared"
echo ""
echo "  See both vaults: baluard vaults list"
echo "  Switch between them: desktop (just desktop-debug) or daemon-backed CLI"
echo "  Open in GUI:  just desktop-debug"
