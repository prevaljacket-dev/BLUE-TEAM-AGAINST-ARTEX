# Règles ARTEX face aux tables réelles de l'espace Sentinel

Revue faite le 30/11/2026 à partir de l'export des tables de l'espace de travail (nom + volume).
Les requêtes n'ont **pas** été exécutées dans l'espace : les noms de colonnes de `Cloudflare_CL` et
surtout de `FORTIGATE_CL` (table personnalisée) sont à confirmer avec les requêtes de la section 1.

## En bref

- **Pas de logs IIS, Apache ou Application Gateway** dans l'espace. Les règles web passent donc par
  **`Cloudflare_CL`** (8,6 M lignes, la source principale), puis par le FortiGate
  (`FORTIGATE_CL`, `CommonSecurityLog`) quand il voit l'URL. Les deux branches sont ajoutées à la
  fonction `ArtexWebRequests` : **aucune règle web n'a eu besoin d'être réécrite.**
- Les requêtes vues par le FortiGate **dont la source est une IP Cloudflare** sont ignorées (elles sont
  déjà dans `Cloudflare_CL` avec la vraie IP du client ; sinon toutes les alertes viseraient Cloudflare).
- Nouvelle colonne `Direction` : les règles d'attaque web (03 à 07) ignorent la navigation sortante des
  utilisateurs que le filtrage web du FortiGate journalise aussi.
- **Pas de Suricata** dans l'espace : la règle 10 ne renverra rien. Elle est remplacée par la nouvelle
  règle **14** (signatures IPS FortiGate + règles WAF Cloudflare), et les signatures Suricata sont
  traduites en signatures IPS FortiGate et en règles Cloudflare (`rules/fortigate`, `rules/cloudflare`).
- **6 nouvelles règles** (12 à 17) exploitent des tables présentes et non utilisées jusqu'ici :
  MDE (processus, fichiers, connexions), SigninLogs, SecurityEvent, Event, IdentityLogonEvents.
  **2 nouvelles chasses** : balayage de ports FortiGate et croisement avec `ThreatIntelIndicators`.

## 1. À lancer d'abord dans Sentinel (5 minutes)

```kusto
// Colonnes réelles des deux tables personnalisées
Cloudflare_CL | getschema | project ColumnName, ColumnType
FORTIGATE_CL  | getschema | project ColumnName, ColumnType
FORTIGATE_CL  | take 20
```

```kusto
// Les sources web sont-elles reconnues ? (après déploiement des fonctions)
ArtexWebRequests
| where TimeGenerated > ago(1h)
| summarize Requetes = count(), SansUA = countif(isempty(UserAgent)), SansURL = countif(isempty(UrlPath))
    by LogSource, Direction
```

```kusto
// Le FortiGate arrive-t-il deux fois (FORTIGATE_CL ET CommonSecurityLog) ?
ArtexFortiGate
| where TimeGenerated > ago(1h)
| summarize Lignes = count(), AvecAttaque = countif(isnotempty(AttackName)), AvecURL = countif(isnotempty(Url))
    by LogSource
```

Si un champ reste vide pour `FORTIGATE_CL`, ajoutez le vrai nom de colonne dans le `coalesce()`
correspondant de `functions/ArtexFortiGate.kql`. Si le FortiGate arrive dans les deux tables, les
compteurs de la règle 06 (rafale) sont doublés : relevez `seuilRequetes` en conséquence.

## 2. Règle par règle

Statuts : ✅ déployable tel quel · 🔧 adapté dans ce dépôt (ou à adapter, avec l'action) · ❌ impossible faute de source.

### Sigma (`rules/sigma`)

| Règle | Table cible dans votre espace | Statut | Requête KQL |
|---|---|---|---|
| `artex_assessment_user_agent` | `Cloudflare_CL` (`ClientRequestUserAgent`) | 🔧 branche Cloudflare ajoutée | règle 01 |
| `artex_toolchain_user_agents` | `Cloudflare_CL` | 🔧 idem | règle 02 |
| `artex_lfi_traversal` | `Cloudflare_CL` (`ClientRequestURI`), FortiGate si URL visible | 🔧 idem | règle 03 |
| `artex_php2shell_session_lfi` | `Cloudflare_CL` pour l'URL ; le corps (`PHP_SESSION_UPLOAD_PROGRESS`) n'est dans aucun log | 🔧 URL ; corps via Cloudflare WAF / IPS FortiGate ; preuve côté serveur : règle 12 | règles 04 et 12 |
| `artex_sqli_xss_probes` | `Cloudflare_CL` | 🔧 idem | règle 05 |
| `artex_instance_on_host` | `DeviceProcessEvents`, `SecurityEvent` (4688), `Syslog` | ✅ | règle 08 |

### Suricata (`rules/suricata/artex.rules`)

Aucune table Suricata dans l'espace : chaque SID est réaffecté.

| SID | Objet | Table cible | Statut | Où |
|---|---|---|---|---|
| 9100001 | UA `ARTEX-Assessment` | `Cloudflare_CL` | 🔧 | règle 01 ; blocage : Cloudflare |
| 9100002 | `artex-update-check` (sortant) | FortiGate filtrage web, si l'UA est journalisé (rare en HTTPS) | 🔧 partiel | règle 11 ; signature IPS `ARTEX.Update.Check` ; à défaut règle 08 et chasse ports 8787/8788 |
| 9100003-05 | En-têtes `X-ARTEX-*` | absents de `Cloudflare_CL` par défaut | 🔧 à activer | champs personnalisés Logpush, ou règle Cloudflare « en-têtes internes » → règle 14 |
| 9100010-11 | Accès à l'UI/API ARTEX (8787) | `DeviceNetworkEvents`, FortiGate (port seulement) | 🔧 | chasse `artex_instance_ports` (FORTIGATE_CL ajouté) |
| 9100012 | `/api/traffic/ingest` | contenu HTTP interne : aucun log | ❌ (sauf IPS FortiGate sur trafic en clair) | signature `ARTEX.API.Traffic.Ingest` |
| 9100020-25 | UA sqlmap, ffuf, nmap, hydra, headless, nuclei | `Cloudflare_CL` | 🔧 | règle 02 |
| 9100030-31 | Callbacks OAST (DNS) | `ASimDnsActivityLogs`, `DeviceNetworkEvents` | ✅ | règle 09 |
| 9100040-41 | Corps `PHP_SESSION_UPLOAD_PROGRESS` | aucun log ne contient le corps | ❌ en détection Sentinel | blocage Cloudflare (selon offre) ou IPS FortiGate ; conséquence visible : règles 12/13 |
| 9100042 | Inclusion `sess_*` | `Cloudflare_CL` | 🔧 | règle 04 |
| 9100050 | LFI générique | `Cloudflare_CL` | 🔧 | règle 03 |
| 9100060 | Rafale HTTP | `Cloudflare_CL` | 🔧 | règle 06 (+ rate limiting Cloudflare) |

### YARA (`rules/yara/artex.yar`)

Sentinel ne lit pas le contenu des fichiers : ces règles restent à lancer sur les serveurs (playbook).

| Règle | Statut | Ce qui la complète dans Sentinel |
|---|---|---|
| `ARTEX_PHP_Session_File_Poisoned` | ❌ dans Sentinel | règle 12 (le code injecté finit par lancer une commande) |
| `ARTEX_PHP_Webshell_Generic` | ❌ contenu ; 🔧 comportement | règle 13 (script créé par le serveur web dans une racine web) |
| `ARTEX_Server_Binary_Or_Config` | ❌ contenu ; ✅ exécution | règle 08 |

### Règles Sentinel existantes (`sentinel/analytics`)

| # | Règle | Tables utilisées chez vous | Statut |
|---|---|---|---|
| 01-02 | User-Agents ARTEX / outils | `Cloudflare_CL`, FortiGate | 🔧 via `ArtexWebRequests` |
| 03-05 | LFI, php2shell, SQLi/XSS | `Cloudflare_CL`, FortiGate | 🔧 + filtre `Direction != "sortant"` |
| 06 | Rafale / énumération | `Cloudflare_CL` (`EdgeResponseStatus` donne les 404) | 🔧 ; le FortiGate n'a pas de code HTTP, il ne compte que dans le volume |
| 07 | Score par IP | `Cloudflare_CL`, FortiGate | 🔧 |
| 08 | Instance ARTEX sur un hôte | `DeviceProcessEvents`, `SecurityEvent`, `Syslog` | ✅ |
| 09 | Callback OAST | `ASimDnsActivityLogs`, `DeviceNetworkEvents` (`DnsEvents` absent, ignoré) | ✅ |
| 10 | Alertes Suricata | aucune | ❌ remplacée par la règle 14 (vous pouvez la désactiver) |
| 11 | `artex-update-check` | `CommonSecurityLog` / `FORTIGATE_CL` si l'UA est journalisé | 🔧 partiel |

Chasses existantes : `artex_ip_timeline`, `artex_slow_scan`, `artex_successful_exploitation` ✅ via la
fonction ; `artex_instance_ports` 🔧 (branche `FORTIGATE_CL` ajoutée).

## 3. Nouvelles règles

| # | Règle | Tables | Pourquoi |
|---|---|---|---|
| 12 | Commande système lancée par un processus web | `DeviceProcessEvents`, `SecurityEvent` 4688 | Preuve qu'une RCE / php2shell a **réussi** : ce que Cloudflare ne peut pas voir |
| 13 | Script déposé dans une racine web par le serveur web | `DeviceFileEvents` | Dépôt de webshell (équivalent comportemental de YARA) |
| 14 | Signatures IPS/WAF d'outils ARTEX ou ≥ 3 familles d'attaque | `FORTIGATE_CL`, `CommonSecurityLog`, `Cloudflare_CL` | Remplace la règle Suricata ; profil d'un agent autonome qui enchaîne les tests |
| 15 | Accès direct à l'origine sans Cloudflare | `FORTIGATE_CL`, `CommonSecurityLog` + watchlist `ArtexOrigines` | La recon d'ARTEX (subfinder, bbot) retrouve l'IP réelle et contourne le WAF |
| 16 | IP d'attaque web qui tente de s'authentifier | `SigninLogs`, `AADNonInteractiveUserSignInLogs`, `SecurityEvent`, `IdentityLogonEvents`, `DeviceLogonEvents` | Phase hydra / ncrack ; une connexion réussie = compte compromis |
| 17 | Exécution à distance façon impacket | `DeviceProcessEvents`, `SecurityEvent` 4688/4697, `Event` 7045 | impacket est dans l'image ARTEX ; signature `\\127.0.0.1\ADMIN$\__` très stable |

Nouvelles chasses : `artex_port_scan` (FortiGate, phase nmap) et `artex_threat_intel_match`
(`ThreatIntelIndicators`, schéma STIX).

Préalable pour la règle 15 : créer la watchlist **`ArtexOrigines`** (colonne et clé de recherche
`OriginIp`) avec les IP publiques et privées (après NAT) des serveurs publiés derrière Cloudflare.

## 4. Tables non utilisées

`EmailEvents`, `EmailUrlInfo`, `EmailAttachmentInfo`, `UrlClickEvents`, `OfficeActivity`,
`CloudAppEvents`, `PowerBIActivity`, `AzureActivity`, `AuditLogs` : ARTEX n'attaque pas par la
messagerie ni par le cloud Microsoft, rien de spécifique à y chercher. `DeviceRegistryEvents` et
`DeviceImageLoadEvents` : utiles seulement pour le module `edr-bypass-re` d'ARTEX, réservé à un
labo Windows ; pas de règle proposée. `Seg_Cg_CL` et `VaronisAlerts_CL` : contenu inconnu, à
préciser (si `Seg_Cg_CL` est un pare-feu ou un WAF, il peut devenir une branche de `ArtexWebRequests`).
`AzureDiagnostics` (24 k lignes) est déjà lu par la fonction au cas où une Application Gateway ou un
Front Door y écrirait.

## 5. Limites

- Requêtes validées hors ligne seulement (syntaxe, expressions régulières, simulation sur
  `samples/access_demo.log`). Le premier passage dans Sentinel peut révéler un nom de colonne à corriger.
- Derrière Cloudflare, le FortiGate ne voit le contenu HTTP que s'il déchiffre le TLS
  Cloudflare → origine : sans cela, ses signatures IPS ARTEX ne verront que l'en-tête TLS.
- La plage d'IP Cloudflare (`ArtexCloudflareRanges`) est figée dans le dépôt : à revérifier sur
  <https://www.cloudflare.com/ips/> deux fois par an.
