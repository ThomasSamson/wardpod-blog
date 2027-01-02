---
title: "La bibliothèque WebSocket ws a quatre CVE, toutes fermées par 8.23.4"
description: "Quatre dénis de service à distance dans ws, le serveur WebSocket de Node.js, ont reçu leur CVE le 29 décembre. Où les chercher dans vos images et quoi déployer."
image: "images/2027-01-02-ws-nodejs-dos-couverture.webp"
---

![Tableau des quatre CVE de ws publiées le 29 décembre 2026, avec la version minimale à déployer par branche. CVE-2026-162252, qui fait planter le processus, et CVE-2026-162253, qui retient de gros tampons jusqu'à épuiser la mémoire, sont corrigées en 8.23.2, 7.5.15, 6.2.8 et 5.2.9, le 9 décembre. CVE-2026-162250, qui prolonge la décompression au-delà de maxPayload, et CVE-2026-162251, qui bloque la boucle d'événements, sont corrigées en 8.23.4, 7.5.16, 6.2.9 et 5.2.10, le 18 décembre](images/2027-01-02-ws-nodejs-dos-couverture.webp)
*Les quatre CVE de ws et la version qui les corrige dans chaque branche. Graphique Wardpod, données des avis GitHub de ws, des enregistrements CVE et du registre npm, consultés le 2 janvier 2027.*

Le 29 décembre au soir, GitHub a publié quatre CVE pour ws, la bibliothèque qui fournit client et serveur WebSocket à de nombreuses applications Node.js. Chacune permet à un pair distant, sans authentification, de rendre un processus Node.js indisponible : plantage, mémoire épuisée ou boucle d'événements bloquée. Les correctifs sont sortis les 9 et 18 décembre, mais un outil qui ne suit que les identifiants CVE ne voit ces failles que depuis le 29 décembre. Elles vont apparaître dans les rapports, souvent sur des images où personne n'a jamais ajouté ws à la main.

## Quatre façons de faire tomber un processus

Les quatre failles sont notées 7,5 en CVSS 3.1 par GitHub, avec le même vecteur (réseau, sans privilège, impact sur la disponibilité seulement). Aucune ne donne accès à des données ni n'exécute de code.

[CVE-2026-162252](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/162xxx/CVE-2026-162252.json) est la plus directe. Une suite de trames bien synchronisées déclenche une `TypeError` non capturée qui fait planter le processus. La preuve de concept de l'[avis GHSA-w7p6-25gg-jppr](https://github.com/websockets/ws/security/advisories/GHSA-w7p6-25gg-jppr) envoie une trame compressée tronquée, puis un octet UTF-8 invalide quelques millisecondes plus tard. [CVE-2026-162253](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/162xxx/CVE-2026-162253.json) joue sur les messages fragmentés : chaque petit fragment garde en mémoire un tampon bien plus grand que lui, et seuls les octets du fragment sont comptés dans `maxPayload`. Selon l'[avis GHSA-rx28-c24h-x234](https://github.com/websockets/ws/security/advisories/GHSA-rx28-c24h-x234), ces tampons restent vivants jusqu'à la fin du message ou jusqu'à épuisement de la mémoire. Ces deux failles sont corrigées depuis le 9 décembre en 8.23.2, 7.5.15, 6.2.8 et 5.2.9.

Les deux autres sont arrivées le 18 décembre. Avec [CVE-2026-162250](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/162xxx/CVE-2026-162250.json), quand l'extension permessage-deflate est active, la décompression zlib continue après le dépassement de `maxPayload`. L'[avis GHSA-8862-65x6-997w](https://github.com/websockets/ws/security/advisories/GHSA-8862-65x6-997w) parle de trames qui pèsent moins de 5 % de la taille maximale autorisée sur le réseau et occupent les emplacements de décompression partagés entre connexions. [CVE-2026-162251](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/162xxx/CVE-2026-162251.json) tient à un `Array.prototype.shift()` appelé sur une file de petits morceaux, d'où un coût quadratique. D'après l'[avis GHSA-25qv-j4h4-x525](https://github.com/websockets/ws/security/advisories/GHSA-25qv-j4h4-x525), TLS rend l'attaque praticable, car chaque enregistrement déchiffré arrive comme un morceau séparé : dans la preuve de concept, une trame de 204 800 octets envoyée à raison d'un octet par enregistrement TLS bloque le serveur environ 44 secondes, contre 1,8 seconde côté client pour l'envoyer. Les versions corrigées sont 8.23.4, 7.5.16, 6.2.9 et 5.2.10.

Ces deux avis du 18 décembre portent la même mention : « This report was submitted with AI assistance » (le rapport a été soumis avec l'aide d'une IA).

![Frise du 7 décembre 2026 au 3 janvier 2027. 9 décembre : versions 8.23.2, 7.5.15, 6.2.8 et 5.2.9, avis GHSA de CVE-2026-162252 et CVE-2026-162253. 18 décembre : versions 8.23.4, 7.5.16, 6.2.9 et 5.2.10, avis GHSA de CVE-2026-162250 et CVE-2026-162251. 29 décembre : publication des quatre enregistrements CVE. 1er janvier 2027 : EPSS entre 0,55 % et 0,97 %](images/2027-01-02-ws-nodejs-dos-calendrier.webp)
*Trois semaines séparent le premier correctif des identifiants CVE. Graphique Wardpod, données du registre npm, des avis GitHub de ws, de cvelistV5 et de FIRST EPSS du 1er janvier 2027.*

## Ce qui est touché, et ce qui ne l'est pas

Toutes les branches maintenues sont concernées, à partir de 5.0.0 pour CVE-2026-162252 et de 2.0.0 pour les failles du 18 décembre. Seule la [version 8.23.4](https://registry.npmjs.org/ws), la dernière publiée, ferme les quatre sur la branche 8. La 8.23.2 ne suffit donc pas.

Le contournement classique, désactiver permessage-deflate, ne couvre qu'une partie du problème. Le [README de ws](https://github.com/websockets/ws/blob/master/README.md) rappelle que l'extension est « disabled by default on the server and enabled by default on the client » (désactivée par défaut côté serveur, activée par défaut côté client). Elle protège de CVE-2026-162250, et de CVE-2026-162252 sauf entre 8.17.0 et 8.23.1, où l'enregistrement CVE précise que la faille reste atteignable extension désactivée. Elle ne change rien pour les deux autres. Les avis citent comme atténuation les options `maxFragments` (à ne pas mettre à 0, qui retire la limite) et `maxBufferedChunks` « if available », c'est-à-dire si la version installée les propose.

Les quatre preuves de concept visent un serveur `WebSocketServer` qui reçoit les trames d'un client. Les avis parlent d'un « peer » sans dire explicitement si un client ws qui se connecte à un serveur malveillant est touché de la même façon.

## Faut-il corriger avant le reste ?

Aucune des quatre CVE n'est au [catalogue KEV de la CISA](https://github.com/cisagov/kev-data) (version 2026.12.31). Au 1er janvier, l'[EPSS de FIRST](https://api.first.org/data/v1/epss?cve=CVE-2026-162250,CVE-2026-162251,CVE-2026-162252,CVE-2026-162253) va de 0,55 % pour CVE-2026-162250 et CVE-2026-162251 à 0,97 % pour CVE-2026-162253. Pour CVE-2026-162252, l'évaluation SSVC de la CISA jointe à l'enregistrement note une preuve de concept publique et une attaque automatisable, sans exploitation observée.

L'impact se limite à la disponibilité, et Kubernetes redémarre un conteneur qui plante. Mais un plantage qui se rejoue à chaque connexion coupe toutes les sessions WebSocket du pod et le fait passer en `CrashLoopBackOff`, et un processus bloqué 44 secondes ne répond plus aux sondes de vivacité. Le critère qui compte est l'exposition : un service Node.js qui accepte des WebSocket depuis internet à travers un Ingress ou un LoadBalancer passe en tête, surtout s'il accepte l'upgrade avant toute authentification. Un serveur de développement ou un outil interne joignable seulement depuis le cluster peut attendre le cycle normal de mise à jour.

## Trouver ws dans les images

ws arrive rarement par un `package.json` écrit à la main. Les dernières versions d'[engine.io](https://registry.npmjs.org/engine.io/latest) (le moteur temps réel de Socket.IO, selon sa fiche npm), d'[@kubernetes/client-node](https://registry.npmjs.org/@kubernetes/client-node/latest), de [puppeteer-core](https://registry.npmjs.org/puppeteer-core/latest) et de [webpack-dev-server](https://registry.npmjs.org/webpack-dev-server/latest) dépendent toutes de ws 8 avec une plage `^8.x`, qui accepte 8.23.4. Il faut donc chercher dans les images construites, pas dans les dépôts.

Lister les images qui tournent, puis chercher ws dans chacune avec syft :

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{range .spec.containers[*]}{.image}{"\n"}{end}{end}' | sort -u > images.txt
while read -r img; do syft -q "$img" | awk -v i="$img" '$1=="ws" && $3=="npm" {print i, $2}'; done < images.txt
```

Chaque version affichée inférieure à 8.23.4, 7.5.16, 6.2.9 ou 5.2.10 selon sa branche est à reconstruire. Dans le dépôt de l'application, `npm ls ws --all` montre quel paquet tire quelle version. Comme les plages des paquets parents acceptent la version corrigée, `npm update ws` suivi d'un nouveau build suffit en général à régénérer le lockfile. Pour une dépendance qui fige une version plus ancienne, le champ `overrides` de `package.json` force la version voulue dans la même branche majeure, par exemple `"overrides": { "ws": "^8.23.4" }`.

En attendant le déploiement, pour un serveur ws que vous contrôlez : vérifiez que `perMessageDeflate` n'est pas activé sans besoin, et ne mettez jamais `maxFragments`, `maxBufferedChunks` ou `maxPayload` à 0.

Wardpod retrouve la version de ws installée dans chaque image de tous les clusters à partir des SBOM, par nom ou par purl (`pkg:npm/ws`), et classe ces CVE plus haut quand le workload qui les porte est exposé par un Ingress, une Gateway API, un LoadBalancer ou un NodePort.

## Sources

- [CVE-2026-162250](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/162xxx/CVE-2026-162250.json), [CVE-2026-162251](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/162xxx/CVE-2026-162251.json), [CVE-2026-162252](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/162xxx/CVE-2026-162252.json) et [CVE-2026-162253](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/162xxx/CVE-2026-162253.json), enregistrements CVE, GitHub (CNA) et CISA-ADP, publiés le 29 décembre 2026
- [GHSA-w7p6-25gg-jppr, DoS via uncaught TypeError when parsing WebSocket frames](https://github.com/websockets/ws/security/advisories/GHSA-w7p6-25gg-jppr), websockets/ws, 9 décembre 2026
- [GHSA-rx28-c24h-x234, Memory exhaustion DoS via retained backing buffers](https://github.com/websockets/ws/security/advisories/GHSA-rx28-c24h-x234), websockets/ws, 9 décembre 2026
- [GHSA-8862-65x6-997w, DoS via unaborted decompression after payload limit exceeded](https://github.com/websockets/ws/security/advisories/GHSA-8862-65x6-997w), websockets/ws, 18 décembre 2026
- [GHSA-25qv-j4h4-x525, DoS via event loop blocking when parsing WebSocket frames](https://github.com/websockets/ws/security/advisories/GHSA-25qv-j4h4-x525), websockets/ws, 18 décembre 2026
- [ws, registre npm](https://registry.npmjs.org/ws), npm, consulté le 2 janvier 2027
- [README de ws](https://github.com/websockets/ws/blob/master/README.md) et [documentation de l'API](https://github.com/websockets/ws/blob/master/doc/ws.md), websockets/ws, consultés le 2 janvier 2027
- [Known Exploited Vulnerabilities, dépôt kev-data](https://github.com/cisagov/kev-data), CISA, version 2026.12.31 du 31 décembre 2026
- [API EPSS](https://api.first.org/data/v1/epss?cve=CVE-2026-162250,CVE-2026-162251,CVE-2026-162252,CVE-2026-162253), FIRST, scores du 1er janvier 2027
- Fiches npm des dernières versions d'[engine.io](https://registry.npmjs.org/engine.io/latest), d'[@kubernetes/client-node](https://registry.npmjs.org/@kubernetes/client-node/latest), de [puppeteer-core](https://registry.npmjs.org/puppeteer-core/latest) et de [webpack-dev-server](https://registry.npmjs.org/webpack-dev-server/latest), consultées le 2 janvier 2027

## Crédits des images

- 2027-01-02-ws-nodejs-dos-couverture.webp : graphique Wardpod, données des [avis de sécurité de ws](https://github.com/websockets/ws/security/advisories), des [enregistrements CVE](https://github.com/CVEProject/cvelistV5) et du [registre npm](https://registry.npmjs.org/ws), consultés le 2 janvier 2027.
- 2027-01-02-ws-nodejs-dos-calendrier.webp : graphique Wardpod, données du [registre npm](https://registry.npmjs.org/ws), des [avis de sécurité de ws](https://github.com/websockets/ws/security/advisories), de [cvelistV5](https://github.com/CVEProject/cvelistV5) et de l'[API EPSS de FIRST](https://api.first.org/data/v1/epss?cve=CVE-2026-162250,CVE-2026-162251,CVE-2026-162252,CVE-2026-162253), 1er janvier 2027.
