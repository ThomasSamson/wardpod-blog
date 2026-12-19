---
title: "PHP : 15 failles corrigées, les images -apache plus exposées que -fpm"
description: "PHP 8.2.37 à 8.6.1 corrigent 15 CVE, dont cinq critiques. Deux ne touchent que mod_php, les autres dépendent d'un charset, d'une locale ou du JIT."
image: "images/2026-12-19-php-decembre-couverture.webp"
---

![Tableau des cinq failles critiques de PHP publiées le 17 décembre 2026, avec leur note CVSS 4.0 et leur effet selon la variante de l'image officielle. CVE-2026-151113 (9,2, module Apache, redirection interne) et CVE-2026-150630 (9,2, module Apache, include interrompu) : oui pour la variante -apache, non pour -fpm. CVE-2026-151070 (9,3, mysqlnd) : touchée dans les deux variantes si la connexion est en gb18030. CVE-2026-128988 (9,2, échappement shell) : touchée si une locale GBK, Big5 ou similaire est en jeu. CVE-2026-150691 (9,2, JIT d'OPcache, désactivé par défaut) : touchée dans les deux variantes si le JIT est activé](images/2026-12-19-php-decembre-couverture.webp)
*Les cinq failles critiques de PHP du 17 décembre 2026 selon la variante de l'image. Tableau Wardpod, données des avis GitHub de php/php-src et des enregistrements CVE du 17 décembre 2026.*

Le projet PHP a publié le 17 décembre les versions 8.2.37, 8.3.38, 8.4.29, 8.5.14 et 8.6.1. Le [fichier NEWS de la branche 8.4](https://github.com/php/php-src/blob/PHP-8.4/NEWS) liste quinze avis de sécurité pour la 8.4.29, et le projet en classe cinq en critique. Les cinq ne pèsent pas pareil dans un cluster. Deux ne concernent que PHP chargé comme module Apache, c'est-à-dire les images `php:*-apache`. Les trois autres exigent une configuration précise : un jeu de caractères chinois sur la connexion MySQL, une locale multioctet transmise au shell, ou le JIT d'OPcache activé. Avant de tout reconstruire en urgence, il faut savoir quelle variante tourne dans chaque pod.

## Les deux failles du module Apache

Le [Dockerfile de l'image officielle `php:8.4-apache`](https://github.com/docker-library/php/blob/master/8.4/trixie/apache/Dockerfile) compile PHP avec `--with-apxs2`, donc sous forme de module Apache (le SAPI `apache2handler`, ou mod_php), et active `mpm_prefork`. C'est cette variante que visent les deux failles suivantes. Les avis précisent tous deux que PHP-FPM et PHP-CGI ne sont pas touchés.

[CVE-2026-151113](https://github.com/php/php-src/security/advisories/GHSA-6mvj-rw88-vq2q) (CVSS 4.0 : 9,2) est un use-after-free. Quand Apache redirige en interne une requête que PHP traite encore, le module démarre puis arrête une seconde requête PHP, et cet arrêt libère de la mémoire que la première continue d'utiliser. Selon [l'enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/151xxx/CVE-2026-151113.json), si une page d'erreur `ErrorDocument 400` locale est servie par PHP, un attaquant sans compte déclenche la faille avec une requête multipart en encodage chunked mal formée, envoyée à n'importe quel script PHP. Le worker plante, et l'exécution de code est possible. L'avis GitHub indique que l'exécution de commandes a été démontrée avec des adresses mémoire connues, qu'il faut encore contourner l'ASLR, et qu'un exploit distant complet est jugé faisable. Il ajoute que définir une page d'erreur PHP pour n'importe quel code de statut ne suffit pas à rendre la faille exploitable.

[CVE-2026-150630](https://github.com/php/php-src/security/advisories/GHSA-q3c8-9r63-7m6r) (9,2) touche les scripts inclus par `virtual()` ou par un include côté serveur (SSI). Si le script inclus est interrompu par une erreur fatale, un dépassement du temps d'exécution ou la fermeture de la connexion par le client, le script appelant continue sur un état invalide. D'après l'avis, plantages, fuites de mémoire du processus et écritures influencées par l'attaquant ont été reproduits. L'exécution de commandes a été démontrée sur une application de test, et l'avis précise qu'il ne s'agit pas d'un exploit universel pour tout usage de `virtual()`.

## Les trois autres, qui demandent une configuration précise

[CVE-2026-151070](https://github.com/php/php-src/security/advisories/GHSA-2pc2-jj6q-5rph) a la note la plus haute (9,3). Le pilote mysqlnd n'échappe pas un octet de tête gb18030 qui n'est pas suivi d'une suite valide. Le serveur MySQL le combine alors avec la barre oblique inverse que PHP place devant l'apostrophe suivante, et l'attaquant sort de la chaîne pour injecter du SQL. Les fonctions concernées sont `mysqli_real_escape_string()`, `PDO::quote()` et les requêtes préparées émulées de PDO_MySQL, qui sont le comportement par défaut. Il faut une connexion en `gb18030`, choisie par l'application ou héritée du serveur quand l'application ne fixe aucun jeu de caractères. Une connexion en `utf8mb4` et les requêtes préparées côté serveur ne sont pas touchées.

[CVE-2026-128988](https://github.com/php/php-src/security/advisories/GHSA-8w5p-3fr7-83xp) (9,2) concerne `escapeshellcmd()`, `escapeshellarg()` et le cinquième argument de `mail()`. Avec une locale dont les octets de suite contiennent de l'ASCII (GBK, GB18030, Big5, Shift_JIS), un métacaractère ou le guillemet fermant échappe à l'échappement, ce qui donne l'exécution de commandes avec les droits du processus PHP. L'enregistrement CVE fait remonter le code à PHP 5.2.6. L'avis précise que les systèmes où PHP et le shell utilisent tous deux une locale C ou UTF-8 n'ont pas le déclencheur démontré.

[CVE-2026-150691](https://github.com/php/php-src/security/advisories/GHSA-72xx-jh52-448m) (9,2) touche le JIT d'OPcache. Si un processus est tué pendant une compilation JIT, d'autres processus qui partagent le cache réutilisent des pointeurs périmés. Selon [l'enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/150xxx/CVE-2026-150691.json), le JIT doit être activé, ce qui n'est pas le réglage par défaut, et l'attaquant ne peut pas provoquer directement cet arrêt.

Les dix autres avis touchent notamment SOAP, OPcache, les sessions et la page de statut d'exemple de PHP-FPM.

## Ce qui fixe la priorité

Aucune de ces CVE ne figure au catalogue KEV de la CISA (flux JSON, version 2026.12.18). Pour chacune, le bloc CISA-ADP de l'enregistrement CVE indique `Exploitation: none` au 17 décembre. Les avis GitHub des failles Apache, mysqlnd et shell décrivent les déclencheurs en prose, sans code de preuve de concept.

![Barres horizontales des scores EPSS du 18 décembre 2026 : CVE-2026-128988 (shell) 1,163 %, CVE-2026-151113 (Apache) 0,533 %, CVE-2026-150691 (JIT) 0,513 %, CVE-2026-150630 (Apache) 0,513 %, CVE-2026-151070 (mysqlnd) 0,409 %](images/2026-12-19-php-decembre-epss.webp)
*Probabilité d'exploitation EPSS des cinq failles critiques au 18 décembre 2026. Graphique Wardpod, données FIRST EPSS du 18 décembre 2026.*

[L'API EPSS de FIRST](https://api.first.org/data/v1/epss?cve=CVE-2026-151113,CVE-2026-151070,CVE-2026-128988,CVE-2026-150630,CVE-2026-150691) donne au 18 décembre entre 0,409 % et 1,163 %. Ces valeurs du lendemain de publication bougeront. Dans un cluster, nous mettrions en tête les pods `php:*-apache` exposés par un Ingress ou un LoadBalancer, surtout si leur configuration sert une page d'erreur en PHP ou utilise `virtual()` ou des SSI. Viennent ensuite les applications qui se connectent à MySQL en `gb18030`. Si l'exécution de code réussit, elle tourne avec les droits du worker : un conteneur en root aggrave la suite.

Les images `php:*-apache` embarquent aussi Apache httpd lui-même, dont la version 2.4.72 a corrigé quatorze CVE la semaine dernière : nous les avons détaillées dans [l'article sur Apache 2.4.72](/blog/2026-12-16-apache-httpd-2472-http2).

## Que faire dans le cluster

Lister les pods qui tournent sur une image PHP officielle, avec leur variante :

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"/"}{.metadata.name}{"\t"}{range .spec.containers[*]}{.image}{" "}{end}{"\n"}{end}' \
  | grep -E '(^|/)php:'
```

Le tag ne suffit pas pour une image applicative construite sur PHP. Dans le conteneur, la version et la présence du module Apache se lisent ainsi :

```sh
kubectl exec -n <ns> <pod> -- php -r 'echo PHP_VERSION, PHP_EOL;'
kubectl exec -n <ns> <pod> -- sh -c 'apache2ctl -M 2>/dev/null | grep -i php'
```

Toute version inférieure à 8.2.37, 8.3.38, 8.4.29, 8.5.14 ou 8.6.1 dans sa branche est touchée. Les tags `8.2.37-apache`, `8.3.38-apache`, `8.4.29-apache`, `8.5.14-apache` et `8.6.1-apache` sont publiés sur [Docker Hub](https://hub.docker.com/_/php). Il reste à reconstruire les images et à redéployer.

Pour les images `-apache` qui ne peuvent pas être reconstruites tout de suite, l'avis de CVE-2026-151113 propose `ErrorDocument 400 default` et `ErrorDocument 500 default`, en vérifiant la configuration héritée et les réécritures. Le Dockerfile officiel n'ajoute aucune directive `ErrorDocument` ; cherchez-les dans votre propre configuration :

```sh
kubectl exec -n <ns> <pod> -- grep -rn ErrorDocument /etc/apache2/
```

Pour les deux autres cas, chaque avis donne son contournement. Pour mysqlnd : une connexion en `utf8mb4`, des requêtes préparées côté serveur, ou le rejet des entrées invalides avec `mb_check_encoding($value, 'GB18030')`. Pour l'échappement shell : une locale C ou UTF-8 pour PHP comme pour `/bin/sh`, et aucune donnée de requête dans le cinquième argument de `mail()`. Le Dockerfile officiel ne définit ni `LANG` ni `LC_*`. Une variable posée par votre manifeste se voit avec `kubectl exec -n <ns> <pod> -- env | grep -E '^(LANG|LC_)'`. Passer de mod_php à PHP-FPM supprime le chemin des deux failles Apache, selon leurs avis, mais c'est un changement d'architecture, pas un correctif du week-end.

Wardpod classe ces CVE de P1 à P4 en croisant le KEV, l'EPSS du jour et l'exposition du workload, et la recherche par purl dans les SBOM retrouve, sur tous les clusters, les images qui embarquent une version de PHP antérieure aux correctifs, même quand leur nom ne contient pas « php ».

## Sources

- [NEWS de la branche PHP-8.4](https://github.com/php/php-src/blob/PHP-8.4/NEWS), php/php-src, entrée « 17 Dec 2026, PHP 8.4.29 »
- [GHSA-6mvj-rw88-vq2q, PHP Apache module use-after-free during internal redirects](https://github.com/php/php-src/security/advisories/GHSA-6mvj-rw88-vq2q), php/php-src, 17 décembre 2026
- [GHSA-q3c8-9r63-7m6r, PHP Apache module memory corruption after an included script is aborted](https://github.com/php/php-src/security/advisories/GHSA-q3c8-9r63-7m6r), php/php-src, 17 décembre 2026
- [GHSA-2pc2-jj6q-5rph, MySQL string escaping bypass with the gb18030 charset can lead to SQL injection](https://github.com/php/php-src/security/advisories/GHSA-2pc2-jj6q-5rph), php/php-src, 17 décembre 2026
- [GHSA-8w5p-3fr7-83xp, Shell escaping bypass with legacy charsets can lead to command injection](https://github.com/php/php-src/security/advisories/GHSA-8w5p-3fr7-83xp), php/php-src, 17 décembre 2026
- [GHSA-72xx-jh52-448m, JIT memory corruption after a process is terminated during a compilation](https://github.com/php/php-src/security/advisories/GHSA-72xx-jh52-448m), php/php-src, 17 décembre 2026
- Enregistrements CVE [CVE-2026-151113](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/151xxx/CVE-2026-151113.json), [CVE-2026-150630](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/150xxx/CVE-2026-150630.json), [CVE-2026-151070](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/151xxx/CVE-2026-151070.json), [CVE-2026-128988](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/128xxx/CVE-2026-128988.json) et [CVE-2026-150691](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/150xxx/CVE-2026-150691.json), PHP (CNA) et CISA-ADP, publiés le 17 décembre 2026
- [Dockerfile de l'image php:8.4-apache](https://github.com/docker-library/php/blob/master/8.4/trixie/apache/Dockerfile), docker-library
- [php, image officielle](https://hub.docker.com/_/php), Docker Hub, tags lus le 19 décembre 2026
- [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), CISA, version 2026.12.18 du 18 décembre 2026
- [API EPSS](https://api.first.org/data/v1/epss?cve=CVE-2026-151113,CVE-2026-151070,CVE-2026-128988,CVE-2026-150630,CVE-2026-150691), FIRST, valeurs du 18 décembre 2026

## Crédits des images

- 2026-12-19-php-decembre-couverture.webp : Wardpod, tableau fait à partir des avis GitHub de php/php-src et des enregistrements CVE du 17 décembre 2026.
- 2026-12-19-php-decembre-epss.webp : Wardpod, graphique fait à partir des données FIRST EPSS du 18 décembre 2026 (https://api.first.org/data/v1/epss).
