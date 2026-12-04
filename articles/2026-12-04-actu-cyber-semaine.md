---
title: "L'actu cyber de la semaine du 27 novembre au 4 décembre 2026"
description: "Drupal SA-CORE-2026-019 et Rejetto HFS exploités selon la CISA, vingt avis node-tar corrigés en 8.x seulement : les mises à jour de la semaine."
image: images/2026-12-04-actu-cyber-semaine-couverture.webp
---

![Frise du vendredi 27 novembre au vendredi 4 décembre 2026. Au-dessus de l'axe, en orange, les ajouts au catalogue KEV : Drupal core et GeoServer le 27, Rejetto HFS et TYPO3 le 30, Acronis Backup le 3 décembre. Sous l'axe, en bleu, les correctifs entrés dans la base GitHub : Traefik ForwardAuth le 30 novembre, OpenTelemetry Collector et les vingt avis node-tar le 2 décembre](images/2026-12-04-actu-cyber-semaine-couverture.webp)
*Six ajouts au KEV et trois correctifs à suivre sur la semaine. Schéma Wardpod, d'après le catalogue KEV de la CISA (version 2026.12.03) et la base GitHub Advisory Database.*

Le correctif Drupal SA-CORE-2026-019, que nous signalions vendredi dernier comme une simple mise à jour, est passé au catalogue KEV de la CISA le jour même : il est exploité. Rejetto HFS l'a rejoint le 30 novembre. Côté bibliothèques, node-tar a reçu vingt avis dont presque aucun n'est corrigé dans la branche 7.x, ce qui impose une montée de version majeure à beaucoup de projets Node.js.

## Drupal : SA-CORE-2026-019 est exploitée

Suite de [notre condensé du 27 novembre](/blog/2026-11-27-actu-cyber-semaine), qui décrivait les versions 11.4.14, 11.3.23 et 10.6.23. Le même jour, la CISA a ajouté la faille au [catalogue KEV](https://github.com/cisagov/kev-data) sous le numéro CVE-2026-136716, avec une échéance au 30 novembre pour les agences fédérales et une demande d'examen forensique. Sa fiche décrit une prise de contrôle du site sans authentification par l'installeur exposé, quand le site se trouve dans un état d'installation inhabituel ou incomplet. La [fiche CVE publiée par Drupal](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/136xxx/CVE-2026-136716.json) classe l'avis « Highly critical » et donne les versions touchées : avant 10.6.23, de 11.0.0 à 11.3.22, de 11.4.0 à 11.4.13. La CISA y a ajouté une note CVSS 3.1 de 9,8. C'est un avis distinct de SA-CORE-2026-017, traité [mercredi 25 novembre](/blog/2026-11-25-drupal-install-php-kev), mais il passe par le même `install.php`.

Ce qui change pour vous : si l'image reconstruite n'est pas encore en production, elle passe en tête de liste, avec le `drush updatedb` décrit dans le condensé de la semaine dernière. Comme la CISA demande un examen forensique, regardez aussi si `install.php` a reçu des requêtes depuis l'extérieur dans les journaux de votre contrôleur Ingress.

## Rejetto HFS : un cookie administrateur forgé, puis du code exécuté

CVE-2026-61500 est entrée au [KEV](https://github.com/cisagov/kev-data) le 30 novembre, avec une échéance au 3 décembre et, là aussi, un examen forensique demandé. La [fiche CVE publiée par VulnCheck](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/61xxx/CVE-2026-61500.json) explique le mécanisme : HFS 3.0.0 à 3.2.0 tire la clé qui signe les cookies de session de `Math.random()` et renvoie, pendant la connexion, d'autres sorties du même générateur à des clients non authentifiés. Avec quelques réponses de connexion, un attaquant reconstitue l'état du générateur, retrouve la clé, forge un cookie administrateur et exécute du code par l'option de configuration `server_code`. Notes de VulnCheck : 9,8 en CVSS 3.1, 9,3 en CVSS 4.0.

Le correctif n'est pas neuf : la [version 3.2.1](https://github.com/rejetto/hfs/releases/tag/v3.2.1) date du 13 juillet 2026, et ses notes préviennent que « multiple security vulnerabilities have been found in all previous versions » (plusieurs failles ont été trouvées dans toutes les versions antérieures). Elles créditent Zach Hanley, de Horizon3.ai, « working with Claude and Anthropic Research » : la découverte s'est faite avec un modèle d'IA. Si vous faites tourner ce serveur de partage de fichiers dans un pod, passez en 3.2.1 au minimum et, si l'instance était joignable, vérifiez ce que contient son option `server_code` :

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.spec.containers[*].image}{"\n"}{end}' | grep -i hfs
```

## GeoServer et TYPO3, déjà traités cette semaine

Deux failles de GeoServer, CVE-2026-120705 et CVE-2026-129243, sont au KEV depuis le 27 novembre ; elles s'enchaînent avec trois autres pour exécuter du code sans compte. Les versions corrigées, l'image Docker et la recherche des requêtes suspectes sont dans [notre article du 28 novembre](/blog/2026-11-28-geoserver-chaine-rce-kev).

Pour TYPO3, la CISA a ajouté le 30 novembre CVE-2026-125160, une fuite du chemin d'envoi des formulaires notée 6,3. [L'article de mercredi](/blog/2026-12-02-typo3-formulaires-kev) donne les versions et l'en-tête CSP à poser dans nginx.

## node-tar : vingt avis, et la correction passe par la 8.0.0

Les 1er et 2 décembre, la [base GitHub Advisory Database](https://github.com/advisories?query=ecosystem%3Anpm+tar) a publié vingt avis sur le paquet npm `tar`, la bibliothèque d'extraction d'archives d'isaacs. La plupart concernent des liens symboliques qui sortent du répertoire d'extraction ou des en-têtes PAX lus différemment selon l'outil, d'autres des plantages et des épuisements de mémoire. Pour s'en servir, un attaquant doit faire extraire par l'application une archive qu'il a préparée. Par exemple, avec [GHSA-hqgx-p3r3-2cfg](https://github.com/isaacs/node-tar/security/advisories/GHSA-hqgx-p3r3-2cfg), publié sur le dépôt le 28 novembre, une archive extraite avec les options par défaut peut créer un lien qui pointe hors du répertoire cible ; l'avis précise que l'écriture arbitraire n'est pas atteinte. La base GitHub classe dix-neuf de ces avis en sévérité haute, alors que la page de cet avis sur le dépôt affiche « Moderate ».

![Barres horizontales des vingt avis GitHub sur le paquet npm tar des 1er et 2 décembre 2026 selon la version qui les corrige : 18 corrigés seulement en 8.0.0, 1 corrigé en 8.0.2, 1 corrigé aussi en 7.5.24](images/2026-12-04-actu-cyber-semaine-node-tar.webp)
*Un seul des vingt avis a un correctif dans la branche 7.x. Graphique Wardpod, données de la GitHub Advisory Database (avis du 1er et du 2 décembre 2026) et du registre npm.*

Le [registre npm](https://registry.npmjs.org/tar) montre la 7.5.24 le 26 novembre, la 8.0.0 le 28 et une série de versions jusqu'à la 8.1.2 le 3 décembre. Dix-huit avis ne sont corrigés qu'en 8.0.0, un en 8.0.2, et un seul aussi en 7.5.24. Or le [journal des modifications](https://github.com/isaacs/node-tar/blob/main/CHANGELOG.md) de la 8.0.0 abandonne Node.js avant la version 22, retire les callbacks, les streams Node.js et l'option `sync`. Pour une application qui extrait des archives envoyées par ses utilisateurs, la mise à jour demande donc du code et peut-être une nouvelle image de base. Repérez d'abord qui utilise `tar` et en quelle version, dans le dépôt ou en CI :

```sh
npm ls tar --all
```

## Traefik : l'authentification ForwardAuth partagée entre clients

L'avis [GHSA-hrpp-p4fc-wwf8](https://github.com/traefik/traefik/security/advisories/GHSA-hrpp-p4fc-wwf8) (CVE-2026-121966, CVSS 4.0 de 7,0) est entré dans la [base GitHub](https://github.com/advisories/GHSA-hrpp-p4fc-wwf8) le 30 novembre, et les scanners qui lisent cette base peuvent désormais le signaler ; Traefik l'avait publié le 21 octobre, au lendemain de la version [3.7.16](https://github.com/traefik/traefik/releases/tag/v3.7.16), et l'avis donne aussi 2.11.60 comme corrigée. Il ne vise que le middleware ForwardAuth relié à un serveur d'authentification qui lie l'identité à la connexion, NTLM ou Negotiate (Kerberos), par exemple IIS en authentification Windows. Les sous-requêtes d'authentification passent par un pool de connexions commun à tous les clients : un client anonyme peut récupérer une connexion déjà authentifiée par un autre utilisateur et accéder au backend sous son identité. En 3.7, les annotations `auth-url` du fournisseur Kubernetes Ingress NGINX sont touchées de la même façon. Les branches 3.0 à 3.6 sont en fin de vie et ne seront pas corrigées : l'avis renvoie vers 2.11.60 ou 3.7.16.

## OpenTelemetry Collector : 10 octets pour 512 Mio de mémoire

Même situation pour [GHSA-vf52-ppm4-c35w](https://github.com/open-telemetry/opentelemetry-collector/security/advisories/GHSA-vf52-ppm4-c35w), publié par le projet le 12 novembre et entré dans la [base GitHub](https://github.com/advisories/GHSA-vf52-ppm4-c35w) le 2 décembre (CVSS 3.1 de 7,5, sans CVE). Les récepteurs OTLP en HTTP et en gRPC décodent le zstd sans limiter la fenêtre du décodeur : une requête d'environ 10 octets fait allouer environ 0,5 Gio, et quelques requêtes répétées font tomber le collector. En gRPC, l'attaque passe sans identifiants même quand une extension `auth` est configurée, parce que la décompression a lieu avant. L'avis précise que `memory_limiter` ne protège pas. Le correctif est dans les modules `confighttp` et `configgrpc` 1.71.0, livrés avec le collector 0.165.0 ; une distribution construite avec `ocb` doit être recompilée. En attendant, retirez `zstd` des `compression_algorithms` des récepteurs HTTP (par exemple `["", "gzip"]`) et limitez par NetworkPolicy qui peut joindre les ports OTLP, puisque le codec gRPC ne se désactive pas.

## Les autres ajouts au KEV

Le 3 décembre, la CISA a ajouté CVE-2026-87887, une faille d'autorisation qui expose des informations dans le plugin Acronis Backup pour cPanel et WHM et dans l'extension pour Plesk, selon la fiche du [KEV](https://github.com/cisagov/kev-data). Elle concerne les hébergeurs mutualisés plus que les clusters.

## À corriger en premier

1. Drupal : 11.4.14, 11.3.23 ou 10.6.23, `drush updatedb`, puis lecture des journaux d'accès à `install.php`.
2. Rejetto HFS : 3.2.1 ou plus, ou arrêt de l'instance si elle ne sert plus.
3. GeoServer et TYPO3 : les versions des articles du [28 novembre](/blog/2026-11-28-geoserver-chaine-rce-kev) et du [2 décembre](/blog/2026-12-02-typo3-formulaires-kev).
4. OpenTelemetry Collector : 0.165.0, ou `zstd` retiré des récepteurs HTTP et ports OTLP fermés aux clients inconnus.
5. Traefik avec ForwardAuth vers NTLM ou Kerberos : 3.7.16 ou 2.11.60.
6. Applications Node.js qui extraient des archives reçues : plan de passage à `tar` 8.x et Node.js 22.

Wardpod classe ces CVE selon le KEV et l'exposition du workload par Ingress, Gateway API, LoadBalancer ou NodePort, et retrouve dans les SBOM de vos clusters les images qui embarquent `tar` ou Drupal, avec leur version.

## Sources

- [Known Exploited Vulnerabilities, dépôt kev-data](https://github.com/cisagov/kev-data), CISA, version 2026.12.03 du 3 décembre 2026
- [CVE-2026-136716, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/136xxx/CVE-2026-136716.json), Drupal (CNA) et CISA-ADP, publié le 26 novembre 2026
- [CVE-2026-61500, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/61xxx/CVE-2026-61500.json), VulnCheck (CNA) et CISA-ADP, publié le 13 juillet 2026
- [HFS v3.2.1](https://github.com/rejetto/hfs/releases/tag/v3.2.1), rejetto, 13 juillet 2026
- [GHSA-hqgx-p3r3-2cfg, SymbolicLink extraction escapes the extraction directory](https://github.com/isaacs/node-tar/security/advisories/GHSA-hqgx-p3r3-2cfg), isaacs/node-tar, 28 novembre 2026
- [Avis npm sur le paquet tar](https://github.com/advisories?query=ecosystem%3Anpm+tar), GitHub Advisory Database, 1er et 2 décembre 2026
- [CHANGELOG.md de node-tar](https://github.com/isaacs/node-tar/blob/main/CHANGELOG.md), isaacs
- [Métadonnées du paquet tar](https://registry.npmjs.org/tar), registre npm
- [GHSA-hrpp-p4fc-wwf8, ForwardAuth authentication-server connection reuse](https://github.com/traefik/traefik/security/advisories/GHSA-hrpp-p4fc-wwf8), Traefik Labs, 21 octobre 2026
- [GHSA-hrpp-p4fc-wwf8 dans la base GitHub](https://github.com/advisories/GHSA-hrpp-p4fc-wwf8), GitHub Advisory Database, 30 novembre 2026
- [Traefik v3.7.16](https://github.com/traefik/traefik/releases/tag/v3.7.16), Traefik Labs, 20 octobre 2026
- [GHSA-vf52-ppm4-c35w, gRPC zstd decoder permits pre-authentication memory exhaustion](https://github.com/open-telemetry/opentelemetry-collector/security/advisories/GHSA-vf52-ppm4-c35w), OpenTelemetry, 12 novembre 2026
- [GHSA-vf52-ppm4-c35w dans la base GitHub](https://github.com/advisories/GHSA-vf52-ppm4-c35w), GitHub Advisory Database, 2 décembre 2026
- [L'actu cyber de la semaine du 20 au 27 novembre 2026](/blog/2026-11-27-actu-cyber-semaine), Wardpod, 27 novembre 2026
- [Drupal : l'installeur install.php exploité, la CISA l'ajoute au KEV](/blog/2026-11-25-drupal-install-php-kev), Wardpod, 25 novembre 2026
- [Cinq failles GeoServer enchaînées, deux déjà exploitées](/blog/2026-11-28-geoserver-chaine-rce-kev), Wardpod, 28 novembre 2026
- [Formulaires TYPO3 : un 6,3 sur 10 suffit pour entrer au KEV](/blog/2026-12-02-typo3-formulaires-kev), Wardpod, 2 décembre 2026

## Crédits des images

- 2026-12-04-actu-cyber-semaine-couverture.webp : schéma Wardpod, d'après le catalogue KEV de la CISA (version 2026.12.03) et la GitHub Advisory Database.
- 2026-12-04-actu-cyber-semaine-node-tar.webp : graphique Wardpod, données de la GitHub Advisory Database (avis du 1er et du 2 décembre 2026) et du registre npm.
