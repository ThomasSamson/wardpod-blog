---
title: "Apache 2.4.72 corrige deux failles à 9,8 qui exigent HTTP/2"
description: "Apache httpd 2.4.72 corrige 14 CVE, dont huit dans le chemin HTTP/2. Les modules chargés et la configuration disent lesquelles visent vos pods."
image: "images/2026-12-16-apache-httpd-2472-couverture.webp"
---

![Barres horizontales des 14 CVE corrigées par Apache httpd 2.4.72, avec la note CVSS 3.1 de la CISA et la gravité Apache. En bleu, les huit qui exigent HTTP/2 : CVE-2026-137827 (9,8, critique, HTTP/2 et résolution DNS inverse), CVE-2026-130807 (9,8, importante, HTTP/2 et TLS), CVE-2026-141404 et CVE-2026-138782 (7,5), CVE-2026-106165, CVE-2026-137884 et CVE-2026-138785 (5,9), CVE-2026-58577 (sans note). En orange, les six autres : CVE-2026-121991 (5,3, mod_ssl), CVE-2026-128881 et CVE-2026-136280 (3,7), puis CVE-2026-140065, CVE-2026-135118 et CVE-2026-130902, sans note](images/2026-12-16-apache-httpd-2472-couverture.webp)
*Les 14 failles corrigées par Apache httpd 2.4.72 et la configuration que chacune demande. Graphique Wardpod, données du fichier CHANGES de la version 2.4.72 et des enregistrements CVE publiés le 10 décembre 2026.*

Le projet Apache HTTP Server a mis en ligne la version 2.4.72 le 9 décembre ; les fichiers sont datés de ce jour sur [le serveur de téléchargement](https://downloads.apache.org/httpd/). Son [journal des changements](https://downloads.apache.org/httpd/CHANGES_2.4.72) liste quatorze correctifs de sécurité, et la CISA en note deux à 9,8. Les deux exigent qu'Apache parle HTTP/2 avec le client. Avant de reconstruire toutes les images qui contiennent `httpd`, il vaut la peine de regarder quels modules vos pods chargent : c'est ce qui sépare une mise à jour urgente d'une mise à jour de routine.

## Les deux failles à 9,8

[CVE-2026-137827](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/137xxx/CVE-2026-137827.json), la seule classée critique par Apache, est un défaut de synchronisation dans mod_http2. D'après l'enregistrement, des requêtes HTTP/2 concurrentes vers une ressource qui demande une résolution DNS inverse de l'adresse du client corrompent le tas et font tomber un processus enfant, avec une exécution de code possible. Apache borne la portée : seuls les serveurs qui ont HTTP/2 activé et une configuration qui fait cette résolution sont touchés, l'enregistrement citant « Require host » et « HostnameLookups On ». Les versions 2.4.17 à 2.4.71 sont concernées, ainsi que toutes les versions de mod_http2 publiées sur GitHub. La faille a été signalée par Bartlomiej Dmitruk, de striga.ai.

[CVE-2026-130807](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/130xxx/CVE-2026-130807.json) est une utilisation après libération dans mod_ssl, sur les mêmes versions 2.4.17 à 2.4.71. Un client sans authentification envoie une erreur de protocole TLS sur une connexion HTTP/2 pendant que des requêtes sont en cours ; le processus enfant plante, et l'exécution de code est possible. Aucune condition de DNS ici : il suffit d'Apache avec TLS et HTTP/2. Apache la classe « importante ». Elle est créditée à Simon Scannell et Anthony Weems (Google Cloud Vulnerability Research) et à Adam Kues (Assetnote).

Pour ces deux CVE, la note de 9,8 en CVSS 3.1 vient de la CISA, ajoutée à l'enregistrement en tant qu'ADP ; Apache ne publie qu'une gravité en mots. Dans la même évaluation SSVC du 10 décembre, la CISA indique « Exploitation: none ».

## Les douze autres

Six autres failles passent par HTTP/2. Deux d'entre elles, notées 7,5 par la CISA, font tomber un processus enfant sans authentification : [CVE-2026-141404](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/141xxx/CVE-2026-141404.json), des DATA envoyées après le GOAWAY du client (versions 2.4.55 et suivantes), et [CVE-2026-138782](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/138xxx/CVE-2026-138782.json), un pseudo-en-tête `:method` plus long que `LimitRequestLine` (2.4.47 et suivantes). [CVE-2026-106165](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/106xxx/CVE-2026-106165.json) contourne un `SSLVerifyClient require` posé par répertoire ou par emplacement, avec des requêtes HTTP/2 concurrentes sur une même connexion TLS 1.2. Les trois dernières font tomber un processus enfant ; l'une d'elles, [CVE-2026-137884](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/137xxx/CVE-2026-137884.json), demande en plus un filtre de sortie comme mod_include, avec `EnableMMAP` activé et `H2CopyFiles` désactivé.

Hors HTTP/2, deux failles touchent l'authentification. [CVE-2026-121991](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/121xxx/CVE-2026-121991.json) fait accepter un certificat client non vérifié après une renégociation TLS 1.2 ou une authentification post-handshake TLS 1.3 déclenchée par un `SSLVerifyClient` par répertoire. [CVE-2026-128881](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/128xxx/CVE-2026-128881.json) peut, de façon aléatoire, laisser passer une requête vers une ressource protégée par Basic ou Digest quand mod_authn_socache utilise les fournisseurs `shmcb` ou `dbm`. Restent un plantage du MPM event sous charge, des cas propres à mod_authnz_ldap et à `SSLVerifyDepth`, et `htcacheclean` lancé en root, qui demande un accès local.

## Ce qui rend la mise à jour prioritaire ou non

Aucune des quatorze n'est au [catalogue KEV de la CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) dans sa version 2026.12.15. Le 15 décembre, [l'EPSS de FIRST](https://api.first.org/data/v1/epss?cve=CVE-2026-137827,CVE-2026-130807) donnait 2,9 % à CVE-2026-137827 et 1,5 % à CVE-2026-130807 ; les douze autres restaient sous 1,1 %.

Le chiffre à regarder est ailleurs. [CVE-2026-119618](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/119xxx/CVE-2026-119618.json), une autre concurrence d'accès dans mod_http2 publiée le 11 novembre, qui touche les versions 2.4.55 à 2.4.70 et peut mener à une exécution de code d'après son enregistrement, a vu son [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2026-119618&scope=time-series) passer de 1,5 % le 15 novembre à 28,2 % le 15 décembre. Elle n'est pas au KEV. Une image restée en 2.4.70 ou avant cumule donc cette faille et les quatorze nouvelles.

![Courbe en escalier de l'EPSS de CVE-2026-119618 du 15 novembre au 15 décembre 2026 : 1,5 à 1,6 % jusqu'au 20 novembre, 15,8 % à partir du 21, 24,9 % à partir du 26, 28,2 % du 29 novembre au 10 décembre, 24,9 % du 11 au 14 décembre, puis 28,2 % le 15. Deux courbes courtes à partir du 11 décembre : CVE-2026-137827 à 2,9 % et CVE-2026-130807 entre 1,3 et 1,5 %. Une ligne pointillée marque la sortie de 2.4.72 le 9 décembre](images/2026-12-16-apache-httpd-2472-epss.webp)
*Probabilité d'exploitation EPSS de trois failles de mod_http2 et mod_ssl, du 15 novembre au 15 décembre 2026. Graphique Wardpod, données FIRST EPSS lues le 16 décembre 2026.*

Côté exposition, la question est de savoir qui parle HTTP/2 avec Apache. Un pod Apache publié par un Service LoadBalancer ou NodePort, avec TLS terminé dans le pod, reçoit directement les connexions des clients. Derrière un Ingress, la connexion TCP qu'Apache reçoit vient du contrôleur, et le protocole utilisé entre les deux dépend de sa configuration : c'est elle qu'il faut vérifier.

## Dans le cluster

Commencez par repérer les conteneurs qui embarquent Apache. Le nom de l'image ne suffit pas toujours, mais il donne une première liste :

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.spec.containers[*].image}{"\n"}{end}' | grep -iE 'httpd|apache'
```

Pour chaque pod trouvé, lisez la version, les modules chargés et les directives en cause. Les commandes ci-dessous valent pour l'image officielle `httpd`, dont [le Dockerfile](https://github.com/docker-library/httpd/blob/master/2.4/Dockerfile) installe le serveur dans `/usr/local/apache2` ; sur une image Debian ou Ubuntu qui utilise le paquet `apache2`, remplacez `httpd` par `apache2ctl` et le dossier par `/etc/apache2`.

```sh
kubectl exec -n <namespace> <pod> -- httpd -v
kubectl exec -n <namespace> <pod> -- httpd -M | grep -E 'http2|ssl|authn_socache'
kubectl exec -n <namespace> <pod> -- grep -RniE '^\s*(Protocols|HostnameLookups|Require\s+(not\s+)?host)' /usr/local/apache2/conf
```

Si `http2_module` apparaît et qu'une directive `Protocols` contient `h2` ou `h2c`, le pod est dans le périmètre des huit failles HTTP/2. Si s'y ajoutent `HostnameLookups On` ou une règle `Require host`, il l'est aussi pour CVE-2026-137827.

La version à déployer dépend de l'origine du binaire :

- image officielle : les tags `2.4.72` (Debian trixie) et `2.4.72-alpine` sont publiés sur [Docker Hub](https://hub.docker.com/_/httpd), mis à jour le 12 et le 16 décembre ; reconstruisez les images qui en dérivent ;
- Ubuntu : [les](https://ubuntu.com/security/CVE-2026-137827) [fiches](https://ubuntu.com/security/CVE-2026-130807) des deux CVE à 9,8 donnent `apache2` corrigé en 2.4.52-1ubuntu4.29 (22.04), 2.4.58-1ubuntu8.21 (24.04), 2.4.66-2ubuntu2.10 (26.04) et 2.4.68-1ubuntu6.3 (26.10), avec la notice USN-9784-1 du 10 décembre ; la 20.04 et les versions plus anciennes sont encore « Needs evaluation ». Ces numéros sont des rétroportages : un scanner qui compare au seul 2.4.72 se trompera.

En attendant la reconstruction, retirer `h2` et `h2c` de la directive `Protocols` sort le serveur du périmètre que les enregistrements décrivent pour CVE-2026-137827 (« Only servers with HTTP/2 enabled ») et pour les failles qui passent par une connexion HTTP/2. Ce n'est pas un contournement publié par Apache, et les clients reviennent alors à HTTP/1.1. Une règle `Require host` sert de contrôle d'accès : ne la supprimez pas sans la remplacer, par exemple par une règle `Require ip` équivalente.

Wardpod classe ces CVE de P1 à P4 selon le KEV, l'EPSS du jour et l'exposition du workload ; la recherche par nom ou par purl dans les SBOM montre quelle version d'Apache tourne sur chaque cluster, y compris dans les images qui n'en portent pas le nom.

## Sources

- [CHANGES_2.4.72](https://downloads.apache.org/httpd/CHANGES_2.4.72), Apache HTTP Server Project, 9 décembre 2026
- [Index des téléchargements d'Apache HTTP Server](https://downloads.apache.org/httpd/), Apache Software Foundation
- [CVE-2026-137827, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/137xxx/CVE-2026-137827.json), Apache Software Foundation (CNA) et CISA-ADP, publié le 10 décembre 2026
- [CVE-2026-130807, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/130xxx/CVE-2026-130807.json), Apache Software Foundation (CNA) et CISA-ADP, publié le 10 décembre 2026
- [CVE-2026-141404](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/141xxx/CVE-2026-141404.json), [CVE-2026-138782](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/138xxx/CVE-2026-138782.json), [CVE-2026-106165](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/106xxx/CVE-2026-106165.json), [CVE-2026-137884](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/137xxx/CVE-2026-137884.json), [CVE-2026-121991](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/121xxx/CVE-2026-121991.json), [CVE-2026-128881](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/128xxx/CVE-2026-128881.json), enregistrements CVE, Apache Software Foundation (CNA) et CISA-ADP, publiés le 10 décembre 2026
- [CVE-2026-119618, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/119xxx/CVE-2026-119618.json), Apache Software Foundation (CNA), publié le 11 novembre 2026
- [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), CISA, version 2026.12.15 du 15 décembre 2026
- [API EPSS](https://api.first.org/data/v1/epss?cve=CVE-2026-137827,CVE-2026-130807), FIRST, valeurs du 15 décembre 2026
- [CVE-2026-137827](https://ubuntu.com/security/CVE-2026-137827) et [CVE-2026-130807](https://ubuntu.com/security/CVE-2026-130807), Ubuntu Security, 10 décembre 2026
- [httpd, image officielle](https://hub.docker.com/_/httpd), Docker Hub
- [Dockerfile de l'image httpd 2.4](https://github.com/docker-library/httpd/blob/master/2.4/Dockerfile), docker-library
- [Apache Patches Critical HTTP/2 Flaw That Could Allow RCE on Servers Using Reverse DNS Lookups](https://thehackernews.com/2026/12/apache-patches-critical-http2-flaw-that.html), The Hacker News, 10 décembre 2026

## Crédits des images

- 2026-12-16-apache-httpd-2472-couverture.webp : graphique Wardpod, données du fichier CHANGES d'Apache httpd 2.4.72 et des enregistrements CVE du 10 décembre 2026.
- 2026-12-16-apache-httpd-2472-epss.webp : graphique Wardpod, données FIRST EPSS lues le 16 décembre 2026 (https://api.first.org/data/v1/epss?cve=CVE-2026-119618&scope=time-series).
