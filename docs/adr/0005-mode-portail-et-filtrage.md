# 0005 — Sessions de portail et filtrage local

Les portails captifs nécessitent parfois le DNS du réseau. Une panne DoH seule
ne suffit plus pour ouvrir une session en clair. La garde exige une réponse
HTTP compatible avec un portail après deux échecs DoH. Un administrateur peut
démarrer une session manuelle même si le DoH répond.

Chaque session dure au plus cinq minutes. Le relais vérifie l’échéance monotone
pour chaque requête. Un changement de réseau annule la session et le retour
du DoH après une panne met fin au secours. La session manuelle n’est pas
enregistrée dans le réglage de mode persistant.

Une liste de suffixes facultative produit des réponses NXDOMAIN localement,
avant le cache et avant tout choix de résolveur. Une liste invalide est rejetée
à la relecture, avec conservation des réglages actifs.

Le menu macOS reste en lecture seule et consomme le même état JSON que
l’outil en ligne de commande. La couverture porte sur l’interface active.
