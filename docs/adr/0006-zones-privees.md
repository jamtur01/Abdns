# Zones privées et diagnostic de routage

Les zones privées désignent un suffixe et un résolveur explicite. Le réseau actif
doit annoncer la passerelle et le domaine DHCP configurés. Ces indices peuvent
être usurpés. Un suffixe privé sans résolveur utilisable échoue sur le relais
sans repli vers un serveur public ou de portail. Le suffixe le plus précis gagne
et la liste de blocage est prioritaire.

Le système peut envoyer des requêtes directement vers un résolveur
supplémentaire, par exemple celui d'un VPN. La commande `abdns explain` affiche
cette configuration macOS séparément de la politique du relais. Le diagnostic
consulte l'état courant et n'envoie aucune requête DNS.
