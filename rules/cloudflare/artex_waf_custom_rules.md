# ARTEX blue team - regles personnalisees Cloudflare WAF

Cloudflare est le premier equipement qui voit les requetes d'ARTEX contre vos sites : c'est la que
l'on peut **bloquer** ce que les regles Sentinel ne font que **constater**. A creer dans
Cloudflare > Securite > WAF > Regles personnalisees (Custom rules), en mode **Log** d'abord
(si votre offre le permet, sinon **Managed Challenge**), puis **Block** apres une semaine sans faux positif.

Commencez chaque nom de regle par `ARTEX` : la regle Sentinel 14 reconnait ces noms dans
`Cloudflare_CL` (champ `SecurityRuleDescription`) et cree un incident.

L'editeur d'expression de Cloudflare valide la syntaxe : collez l'expression dans « Edit expression ».

| Nom | Expression | Remplace |
|---|---|---|
| ARTEX - User-Agents ARTEX et outils | `(http.user_agent contains "ARTEX-Assessment/") or (http.user_agent contains "sqlmap/") or (http.user_agent contains "Fuzz Faster U Fool") or (http.user_agent contains "Nmap Scripting Engine") or (http.user_agent contains "(Hydra)") or (lower(http.user_agent) contains "nuclei") or (lower(http.user_agent) contains "dalfox")` | Sigma UA, SID 9100001, 9100020-25 |
| ARTEX - En-tetes internes | `any(lower(http.request.headers.names[*])[*] in {"x-artex-replay-nonce" "x-artex-hook"})` | SID 9100003-04 |
| ARTEX - php2shell inclusion de session | `url_decode(http.request.uri.query) contains "sess_" and (url_decode(http.request.uri.query) contains "../" or url_decode(http.request.uri.query) contains "/tmp/" or url_decode(http.request.uri.query) contains "/var/lib/php")` | Sigma php2shell, SID 9100042 |
| ARTEX - php2shell upload progress (*) | `any(http.request.body.form.names[*] == "PHP_SESSION_UPLOAD_PROGRESS")` | SID 9100040-41 |
| ARTEX - LFI | `url_decode(http.request.uri.query) contains "../../../" or url_decode(http.request.uri.query) contains "/etc/passwd" or url_decode(http.request.uri.query) contains "php://filter" or url_decode(http.request.uri.query) contains "php://input" or url_decode(http.request.uri.query) contains "data://text/plain"` | Sigma LFI, SID 9100050 |

(*) Les champs du corps de requete (`http.request.body.*`) ne sont pas disponibles sur toutes les
offres Cloudflare. Si l'editeur les refuse, gardez la signature FortiGate `ARTEX.PHP2Shell.Upload.Progress`
ou la regle Sentinel 12 (execution de commande cote serveur).

Les ensembles geres (Cloudflare Managed Ruleset, OWASP Core Ruleset) couvrent deja une grande partie
des sondes SQLi/XSS ; la regle Sentinel 14 lit aussi leurs declenchements.

## Rendre les en-tetes visibles dans Sentinel

Par defaut, Logpush n'envoie pas les en-tetes de requete. Pour que `Cloudflare_CL` contienne
`X-ARTEX-*`, ajoutez-les aux **champs personnalises** du job Logpush « HTTP requests »
(Analytics & Logs > Logpush > job > Custom fields : en-tetes de requete `x-artex-replay-nonce`,
`x-artex-hook`), puis le champ `RequestHeaders` dans la liste des champs exportes.

## Verrouiller l'origine

La regle Sentinel 15 detecte les attaques qui contournent Cloudflare en visant l'IP reelle du serveur.
Le correctif durable est de n'accepter, sur le FortiGate, que les plages Cloudflare
(<https://www.cloudflare.com/ips/>) vers les serveurs publies, et/ou d'activer
« Authenticated Origin Pulls ».
