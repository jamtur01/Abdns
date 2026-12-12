# abdns — DNS chiffré pour votre ordinateur, compatible avec les portails captifs

<p align="center"><img src="docs/assets/social-preview.png" alt="abdns — DNS chiffré pour votre ordinateur" width="640"></p>

[![CI](https://github.com/abnd-corp/Abdns/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/abnd-corp/Abdns/actions/workflows/ci.yml)

[English](README.md) · **Français**

**abdns est un client DNS-over-HTTPS (DoH) local pour macOS et Linux. Il envoie les requêtes ordinaires aux résolveurs chiffrés dans l'ordre choisi et peut passer au DNS du réseau sur un Wi-Fi captif. Les noms locaux utilisent le résolveur du réseau. Les requêtes ordinaires envoyées en clair sont journalisées et font l'objet de notifications groupées.**

Il est écrit en Rust : un petit service (`abdnsd`) et un outil en ligne de commande (`abdns`), avec son propre client DoH (rustls, HTTP/2, magasin de certificats du système). Windows est prévu.

## Pourquoi

- **Votre résolveur, pas celui d'un autre.** Le poste interroge votre résolveur DoH auto-hébergé (Unbound, Knot Resolver, AdGuard Home, Pi-hole derrière un frontal DoH…), même joignable par sa seule adresse IP.
- **Pas de censure des résolveurs publics.** Dans plusieurs pays, les grands résolveurs publics appliquent des blocages ordonnés par la justice ou se retirent : en France, Google, Cloudflare, Cisco OpenDNS et DNS4EU ont reçu des ordres de blocage, et Quad9 cesse de servir les utilisateurs français le 24 novembre 2026.
- **Des secours chiffrés, dans votre ordre.** Si votre résolveur tombe, le serveur suivant de votre liste répond, puis le suivant. Les serveurs sont joints par adresse IP, sans requête DNS préalable. Les serveurs DoH doivent répondre directement en HTTPS.
- **Prise en charge des portails captifs.** Quand les résolveurs chiffrés sont injoignables et qu’Abdns détecte un portail HTTP, il ouvre sa page et utilise temporairement le DNS du réseau.
- **Journal des requêtes en clair.** En mode de secours, abdns journalise les requêtes ordinaires envoyées au DNS du réseau. Les notifications résument les nouveaux noms. Les noms locaux et les propres sondes réseau d'abdns sont exclus.

## Fonctionnement

```
applications ──► abdns (127.0.0.1:53) ──DoH──► serveur 1 (votre résolveur)
                    │                    └─DoH──► serveur 2, serveur 3… dans l'ordre, seulement si le précédent échoue
                    ├── noms locaux (.local, .lan, inverse de 192.168.x.x…) ──► DNS du réseau, sans notification
                    └── dernier recours : DNS du réseau (DHCP), en clair, signalé
```

| Situation | Réaction d'abdns |
|---|---|
| Le serveur 1 est disponible | Il reçoit en DoH les requêtes ordinaires sans réponse valide en cache |
| Le serveur 1 est injoignable | Les serveurs disponibles sont essayés dans l'ordre de configuration, puis les serveurs mis de côté si nécessaire. Les contrôles interrogent tous les serveurs |
| Un secours est utilisé depuis 1 min | Une notification (« Secours utilisé »), une autre au retour du serveur 1 |
| Aucun serveur DoH ne renvoie de message DNS exploitable et une réponse est en cache | La dernière réponse connue peut être servie jusqu'à un jour après expiration |
| Tous les serveurs DoH sont injoignables lors de deux contrôles consécutifs **et** Abdns détecte un portail (portail captif, DoH bloqué) | Ouverture de la page et accès au DNS du réseau pour les requêtes ordinaires pendant cinq minutes au maximum |
| Le DNS chiffré répond de nouveau | Retour au chiffré, avec la durée et le nombre de domaines distincts suivis pour les notifications |
| Nom du réseau local (`nas.lan`, `imprimante.local`, `box.home.arpa`, domaine DHCP, recherche inverse d'une adresse privée comme 192.168.x.x) | Envoyé au DNS du réseau s'il est connu. Sinon, la requête échoue localement. Ces noms sont exclus des rapports |
| Échec DNSSEC (SERVFAIL de votre résolveur) | Reste une erreur : jamais une raison de passer en clair |
| Le fichier de configuration change | Vérifié environ toutes les 5 s. Un fichier invalide est signalé et l'ancienne configuration reste en service |
| abdns s'arrête normalement | Le service rétablit les réglages qu'il a modifiés et signale les erreurs. Les réglages sauvegardés survivent à un redémarrage du service. Sur macOS, une modification manuelle ultérieure (y compris le retour au DHCP) est conservée |

### Délai des requêtes chiffrées

Les tentatives DoH partagent un délai de 1,75 seconde. Chaque tentative prend une part
du temps restant pour laisser aux serveurs suivants le temps de répondre. À l'expiration
du délai, Abdns renvoie une réponse admissible du cache ou SERVFAIL. Le diagnostic indique la
phase et la durée sans afficher le nom demandé ni l'URL.

### Transport DoH

Abdns joint les serveurs directement en HTTPS. Une URL avec un nom exige une IP de
démarrage. Le client vérifie la réponse puis essaie le serveur suivant en cas d'échec du
transport ou du protocole.

### Les portails captifs, pas à pas

1. Vous rejoignez le Wi-Fi d'un train ou d'un hôtel. Avant la connexion, le réseau bloque tous les serveurs de votre liste.
2. Après deux contrôles DoH infructueux, Abdns recherche un portail avec le DNS du réseau. Un portail détecté déclenche une session DNS en clair de cinq minutes au maximum.
3. Il charge la page d'essai HTTP d'Apple. Si la réponse correspond à un portail reconnu, abdns ouvre la cible HTTP(S) de la redirection ou la page d'essai dans le navigateur.
4. Une fois connecté, vos serveurs chiffrés redeviennent joignables. Abdns les contrôle environ toutes les 10 s en mode local et vous prévient au retour au chiffré.

Si la détection échoue ou que le DoH répond avant la connexion, utilisez
`abdns mode local` pour demander une session de cinq minutes et ouvrir la page
d’essai. Cette commande exige les droits d’administration et un résolveur réseau.
Un changement de réseau met fin à la session. Un changement de point d’accès confirmé
sur le même réseau Wi-Fi conserve le délai initial. Les connexions DoH sont renouvelées
au changement de réseau ou à la sortie de veille, et le cache DNS est conservé.
Utilisez `abdns mode auto` ou
`abdns mode encrypted` pour y mettre fin. Le retour du DoH après une panne
termine la session plus tôt. Après expiration, l’ouverture automatique attend
un changement de réseau ou le retour du DoH.

`local_fallback = false` désactive les sessions automatiques. Une connexion
manuelle reste possible. Le DNS du réseau reste utilisé pour les noms locaux.

### Des notifications limitées

| Événement | Notifications |
|---|---|
| Passage sur le DNS du réseau | 1 |
| Domaines envoyés en clair | les nouveaux noms, groupés environ toutes les 5 min après le premier rapport, avec un bilan à la sortie du mode local |
| Toujours en clair | 1 toutes les 30 min |
| Retour au chiffré | 1 |
| Portail captif | 1 par réseau |
| Secours utilisé / serveur principal rétabli | 1 chacun |
| Configuration rechargée ou ignorée | 1 |

Les notifications courantes sont limitées à six par tranche de dix minutes. La détection
du portail, le passage en clair et la fin du mode en clair sont signalés séparément.
Le journal du service indique les motifs de début et de fin de session, le résultat du
lancement du navigateur et les saturations du relais. Pour chaque sonde, il indique
le déclencheur, le résultat DNS, le pair HTTP, la durée et la décision ou l’étape
en échec. Sur macOS, exécuter `sudo -v`, puis
`python3 tools/portal_trace.py --interface en0 --seconds 600` (Python 3.10+)
depuis le dépôt pour corréler ces événements avec DNS, HTTP(S), les décisions
de Grinch et les visites Chrome. Le répertoire privé affiché contient les
origines des cibles, sans chemin ni contenu des pages.

## Installation (macOS et Linux)

abdns est fait de deux programmes, comme `sshd` et `ssh` d'OpenSSH : **`abdnsd`**, le service, seule partie qui tourne en administrateur ; et **`abdns`**, l'outil en ligne de commande, qui le pilote par une socket locale protégée (un administrateur change le mode ou relit la configuration sans `sudo`).

### Homebrew (macOS)

La formule du dépôt sert aux versions de développement de la branche principale. Utilisez l'installation depuis les sources ci-dessous en attendant une formule stable dans le tap.

### Archive d'une version (macOS)

La tâche de publication construit une archive Apple Silicon et Intel avec sa somme SHA-256. Lorsqu'elle est disponible sur la [page des versions](https://github.com/abnd-corp/Abdns/releases), téléchargez-la et vérifiez la somme avant l'installation :

```sh
tar -xzf abdns-*-macos-universal.tar.gz && cd abdns-*-macos-universal
sudo install -m 755 abdns abdnsd /usr/local/bin/
sudo mkdir -p /etc/abdns && sudo cp config.example.toml /etc/abdns/config.toml
sudo abdns install        # service launchd, démarré tout de suite et au démarrage
```

### Depuis les sources

```sh
make release
sudo mkdir -p /etc/abdns
sudo cp -n config.example.toml /etc/abdns/config.toml
sudo nano /etc/abdns/config.toml
sudo make install         # programmes, pages de manuel, service launchd
```

### Linux

Linux demande systemd et systemd-resolved (`resolvectl`). NetworkManager (`nmcli`) est facultatif mais conseillé : abdns lit le DNS du réseau dans son bail DHCP et le lui rend quand il s'arrête.

```sh
make release
sudo mkdir -p /etc/abdns
sudo cp -n config.example.toml /etc/abdns/config.toml
sudo nano /etc/abdns/config.toml
sudo make install         # programmes, pages de manuel, abdnsd.service (systemd)
```

Les notifications et la page du portail captif demandent `notify-send` (libnotify) et `xdg-open` (xdg-utils) dans une session graphique. Le journal : `abdns logs -f` (`journalctl -u abdnsd`).

### Avec nix-darwin (macOS)

La flake fournit des paquets pour macOS Apple Silicon et Linux ARM64 et x86-64. Sur un Mac Intel, utilisez les sources ou l’archive de version. Le module prépare la configuration modifiable et le journal avant de charger le service. Si `initialSettings` est absent, créez `configFile` avant l’activation. Suivez le journal avec `sudo abdns logs -f`.

```nix
# flake.nix
inputs.abdns = { url = "github:abnd-corp/Abdns"; inputs.nixpkgs.follows = "nixpkgs"; };
# modules
abdns.darwinModules.default
{
  services.abdns = {
    enable = true;
    # Écrit dans /etc/abdns/config.toml seulement s'il n'existe pas ; ensuite, modifier ce fichier.
    initialSettings = {
      language = "fr";
      network_services = [ "Wi-Fi" "USB 10/100/1000 LAN" ];
      server = [
        { name = "Mon résolveur"; url = "https://203.0.113.5/dns-query"; }
        { name = "Mullvad"; url = "https://dns.mullvad.net/dns-query"; ip = "194.242.2.2"; }
      ];
    };
  };
}
```

Au démarrage du Mac, le service attend que `/nix/store` soit monté.
Pour retirer le service nix-darwin, définissez `services.abdns.enable = false;` puis appliquez la configuration avec `darwin-rebuild switch`.

### Chemin DoH secret (facultatif)

Si votre résolveur protège son adresse DoH par un chemin secret (`https://203.0.113.5/dns-query/<jeton>`), gardez le jeton hors de la configuration : le serveur reçoit une `url` terminée par `/` et un `token_file`, puis :

```sh
sudo abdns token
```

Collez le jeton ou l'adresse complète et appuyez sur Entrée. Sur macOS et Linux, la
saisie est masquée dans le terminal. La commande accepte aussi une ligne via un tube
et demande une relecture si Abdns tourne. Les nouveaux fichiers de jeton ont le mode
0600. Gardez les fichiers existants accessibles à la racine seule. Les erreurs DoH
omettent l'adresse.

## Configuration

`/etc/abdns/config.toml`, relu dès qu'il change. Seul `[[server]]` est obligatoire.

```toml
language = "fr"           # notifications en "en" ou "fr"
local_fallback = true     # DNS du réseau en dernier recours (portails captifs)

[[server]]                # essayé en premier
name = "Google"
url = "https://8.8.8.8/dns-query"

[[server]]                # essayé si le premier échoue
name = "Cloudflare"
url = "https://1.1.1.1/dns-query"
```

Le tableau complet des clés est dans le [README anglais](README.md#configuration). Google et Cloudflare ne sont que des exemples connus ; parmi les secours sans journaux ni filtre : [Mullvad DNS](https://mullvad.net/fr/help/dns-over-https-and-dns-over-tls) (`https://dns.mullvad.net/dns-query`, `194.242.2.2`), [DNS.SB](https://dns.sb) (`https://doh.dns.sb/dns-query`, `185.222.222.222`) et [Digitale Gesellschaft](https://www.digitale-gesellschaft.ch/dns/) (`https://dns.digitale-gesellschaft.ch/dns-query`, `185.95.218.42`).

### Expliquer le routage DNS

`abdns explain host.internal.example` affiche la politique du service sans lancer
de requête DNS. Ajoutez `--json` pour obtenir un résultat structuré. Il faut
pouvoir accéder à la socket de commande. Sur macOS, la commande indique aussi
le résolveur supplémentaire qui correspond au nom, par exemple Tailscale.
Les requêtes propres à une application ou liées à une interface peuvent
prendre une autre route.

### Zones DNS privées

Une règle `[[private_zone]]` envoie un suffixe et ses sous-domaines vers un seul
résolveur. La passerelle active et le domaine DHCP doivent correspondre. Ces
indices réseau peuvent être usurpés. Le suffixe le plus précis gagne. Si le
réseau ne correspond pas ou si le résolveur échoue, Abdns renvoie `SERVFAIL` sans
interroger les DNS publics ou du portail. La liste de blocage reste active.
Les routes du système, comme le DNS scindé de Tailscale, peuvent contourner le
relais. Voir [l'exemple](README.md#private-dns-zones).

### Blocage local

Réglez `blocklist_file = "/etc/abdns/blocklist.txt"` avec un suffixe de domaine
ASCII par ligne. Le suffixe `ads.example` bloque aussi ses sous-domaines.
Les lignes vides et les commentaires `#` sont acceptés. Lancez
`abdns reload` après une modification. Une requête bloquée reçoit un NXDOMAIN
local avant la consultation du cache ou l’envoi réseau, même pendant une session
de portail. Appliquez la même politique à chaque serveur DoH si vous utilisez
aussi le filtrage côté résolveur.

## Utilisation

```sh
abdns status                  # état du service, couverture de l’interface active, mode et serveurs
abdns test                    # teste chaque serveur et envoie une requête UDP inédite au relais local
abdns check                   # vérifie le fichier de configuration, comme sshd -t
abdns mode local              # demande une session de portail de cinq minutes
abdns mode encrypted          # interdit le secours en clair pour les noms ordinaires
abdns mode auto               # revient au choix automatique
abdns reload                  # relit la configuration tout de suite
abdns logs -f                 # suit le journal du service
abdns --json status           # sortie pour les scripts
```

Pages de manuel : `man abdns`, `man abdnsd`. Autocomplétion : `abdns completions zsh|bash|fish` (installée d'office par Homebrew et Nix). Le journal des requêtes en clair se trouve par défaut dans `/var/log/abdns/clear.log`. Seul le propriétaire lit le journal en clair et son archive. Le journal du service signale les erreurs d’écriture sans lister les noms demandés. Les notifications peuvent omettre des noms lors d'un pic de requêtes.

Les notifications passent par `osascript` : autoriser **Éditeur de script** dans Réglages › Notifications. Sous Linux, elles passent par `notify-send`, dans la session graphique de l'utilisateur connecté.

### Barre des menus macOS

Avec nix-darwin, activez `services.abdns.menu.enable = true;` pour installer
l’application et la lancer à l’ouverture de session. Sur Apple Silicon, vous
pouvez aussi construire l’application avec `nix build .#menu`.

Pour une compilation Xcode, lancez `make menu` avec Xcode et XcodeGen puis ouvrez
`target/menu/Build/Products/Release/AbdnsMenu.app`. Le menu affiche l’interface
active, le résolveur et la couverture DNS. Il utilise la commande système pour la
configuration nix-darwin par défaut, et la commande intégrée pour les autres
chemins. Utilisez `--config FICHIER` pour un lancement manuel personnalisé.

## Questions fréquentes

**Comment utiliser mon propre serveur DNS-over-HTTPS sur macOS avec un secours ?**
Les profils DNS chiffrés de macOS n'acceptent qu'un serveur, sans secours. abdns règle le DNS du système sur un client local qui essaie votre serveur d'abord, vos secours ensuite, dans l'ordre où vous les écrivez.

**Le DNS chiffré fonctionne-t-il derrière un portail captif (Wi-Fi SNCF, hôtel, aéroport) ?**
Abdns ouvre les portails HTTP reconnus quand le DoH est injoignable. Utilisez la session manuelle pour un portail non détecté.

**Quels résolveurs DNS ne sont pas censurés en France ?**
Votre propre résolveur, ou des résolveurs sans journaux hors de la juridiction française comme Mullvad, DNS.SB ou Digitale Gesellschaft. Google, Cloudflare, Cisco et DNS4EU appliquent les ordres de blocage français, et Quad9 quitte la France le 24 novembre 2026.

**Les noms locaux comme `nas.lan` ou les recherches inverses de 192.168.x.x partent-ils sur Internet ?**
Les noms locaux utilisent le DNS du réseau dans tous les modes. Si aucun résolveur du réseau n'est connu, la requête échoue localement. Ces noms sont exclus des rapports.

**Peut-on changer de serveurs sans redémarrer ?**
Oui. Abdns vérifie le fichier environ toutes les 5 secondes. Utilisez `abdns reload` pour demander une relecture, notamment après un changement de jeton seul. Une configuration invalide laisse l'ancienne en service. Redémarrez après un changement des adresses d'écoute ou du répertoire d'état.

**abdns fonctionne-t-il avec un VPN ?**
Un VPN peut fournir son propre DNS ou modifier la route par défaut. Le comportement dépend de ses réglages DNS et de routage.

**Que se passe-t-il si abdns plante ?**
Un arrêt brutal comme SIGKILL empêche la restauration du DNS. Le système peut continuer à pointer vers le relais jusqu'au redémarrage du service ou au rétablissement manuel du DNS.

**Faut-il Nix ?**
Non. Homebrew, l'archive d'une version et `make install` fonctionnent sans.

## Limites

- macOS et Linux pour l'instant ; Windows est prévu (`src/platform/`).
- Linux : systemd-resolved est nécessaire. abdns prend en charge les interfaces physiques (Ethernet, Wi-Fi) par lesquelles le poste sort, pas les VPN, ponts ni conteneurs, qui gardent leur DNS. Abdns vérifie ses réglages environ toutes les 5 secondes.
- Pendant une session de portail, les requêtes ordinaires autorisées par la liste locale utilisent le DNS du réseau. Les réponses échappent au filtrage et à la validation DNSSEC du résolveur DoH.
- Sur macOS, le DNS du réseau vient du bail DHCP IPv4. Sur Linux, abdns consulte le bail DHCP lorsqu'il est disponible, puis les réglages systemd-resolved de l'interface.
- Les navigateurs ou applications réglés sur leur propre DNS sécurisé, et le Relais privé iCloud, contournent le DNS du système. Régler le DNS sécurisé de Firefox et Chrome sur « système ».

### Rétablissement du DNS en déplacement

Un seul service Abdns à la fois peut gérer le DNS du système.

Sous macOS et Linux, le service suspend les sondes DoH périodiques en l’absence de route
par défaut et les reprend dès qu’il en détecte une.

Abdns enregistre les réglages DNS avant de prendre la main et les réconcilie au
redémarrage. Sous macOS, un changement d'association Wi-Fi détecté met fin au repli. Sous
Linux, les domaines de recherche sont conservés.

## Développement

```sh
make check                      # formatage, Clippy (avertissements bloquants), tests : ce que la CI exige
make build
```

Pour essayer abdns sans toucher au DNS du système : un port `listen` au-dessus de 1024, `cargo run --bin abdnsd -- --config essai.toml --no-system`, puis `dig @127.0.0.1 -p <port> example.com`. L'intégration du service à Windows est prévue. Dépendances et changelogs : [`docs/stack.md`](docs/stack.md) ; décisions : [`docs/adr/`](docs/adr/).

## Contribuer

Voir [CONTRIBUTING.md](CONTRIBUTING.md). Failles : [SECURITY.md](SECURITY.md).

## Licence

abdns est un logiciel libre sous [GNU Affero General Public License v3.0 seulement](LICENSE) (AGPL-3.0-only) : vous pouvez l'utiliser, l'étudier, le modifier et le partager. Si vous distribuez une version modifiée, ou si d'autres machines utilisent une version modifiée à travers le réseau (par exemple comme relais DNS d'un bureau), vous devez en publier le code source sous la même licence.

Le nom « abdns » désigne les versions officielles de ce dépôt ; une version modifiée doit porter un autre nom.
