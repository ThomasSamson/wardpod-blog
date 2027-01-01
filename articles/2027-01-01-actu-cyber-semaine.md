---
title: "L'actu cyber de la semaine du 25 décembre 2026 au 1er janvier 2027"
description: "GLPI et son plugin GenericObject entrent au KEV de la CISA ; neuf versions piégées d'AdalFlow publiées sur PyPI volent les identifiants à l'import."
image: "images/2027-01-01-actu-cyber-semaine-couverture.webp"
---

![Barres empilées des 16 ajouts au catalogue KEV de la CISA du 25 décembre 2026 au 1er janvier 2027, un bloc par CVE. Aucun ajout les 25, 26 et 27 décembre ni le 1er janvier. Le 28 décembre, 3 : SonicWall SMA1000, Movable Type, Rocket Terminal Emulator. Le 29, 4 : Nu Html Checker, GLPI et GLPI GenericObject, en bleu, et CAREL boss. Le 30, 8 : VMware vCenter, quatre PaperCut et trois Trellix HX Console. Le 31, 1 : HaloPSA](images/2027-01-01-actu-cyber-semaine-couverture.webp)
*Les ajouts au KEV de la semaine, jour par jour. Graphique Wardpod, données du catalogue KEV de la CISA (dépôt cisagov/kev-data), version 2026.12.31 du 31 décembre 2026.*

Semaine de fêtes, peu de nouvelles versions, mais deux sujets qui demandent une vérification dès ce matin. La CISA a ajouté au catalogue KEV deux failles de GLPI, l'outil de gestion de parc et de tickets, et le soir du 24 décembre, neuf versions piégées de la bibliothèque Python AdalFlow ont été publiées sur PyPI. Le reste de la semaine est fait de CVE attribuées à des correctifs déjà sortis, qui vont apparaître dans vos scanners : 30 pour node-forge, une à 9,1 pour authentik, quatre pour HAProxy.

## GLPI : le plugin GenericObject et une faille de 2020 au KEV

Le 29 décembre, le [catalogue KEV](https://github.com/cisagov/kev-data) a reçu [CVE-2026-52728](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/52xxx/CVE-2026-52728.json), dans le plugin GenericObject de GLPI, et [CVE-2020-15175](https://github.com/CVEProject/cvelistV5/blob/main/cves/2020/15xxx/CVE-2020-15175.json), dans GLPI lui-même. La première touche les versions 2.12.0 à 2.14.14 du plugin : le nom d'un type d'objet personnalisé est recopié dans un fichier PHP de traduction généré, et un utilisateur authentifié qui a le droit de modifier les types peut y injecter du PHP exécuté par le serveur. L'[avis du projet](https://github.com/pluginsGLPI/genericobject/security/advisories/GHSA-6r3j-74pf-v7q5) la note 8,9 en CVSS 4.0, précise que seules les versions compatibles avec GLPI 10 sont concernées et donne 2.14.15 comme version corrigée. La seconde permet, dans GLPI avant 9.5.2, de supprimer le fichier `.htaccess` du répertoire `files/` sans être authentifié, puis d'y lire sessions et journaux, dont le jeton de session d'un administrateur. Dans les deux enregistrements CVE, l'évaluation SSVC de la CISA datée du 28 décembre classe l'exploitation comme active. L'échéance fixée aux agences fédérales américaines tombe aujourd'hui.

La dernière version de la branche 2.14, la 2.14.16 du 28 septembre, ajoute selon son [journal des modifications](https://github.com/pluginsGLPI/genericobject/blob/2.14.16/CHANGELOG.md) des contrôles de droits sur les actions des types d'objets : c'est elle qu'il faut viser. Pour trouver les pods GLPI, puis la version du plugin installée, y compris sur un volume monté :

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.spec.containers[*].image}{"\n"}{end}' | grep -i glpi
kubectl exec -n <namespace> <pod> -- sh -c 'find / -path "*genericobject/setup.php" -exec grep -H PLUGIN_GENERICOBJECT_VERSION {} \; 2>/dev/null'
```

## AdalFlow : neuf versions piégées sur PyPI le soir du réveillon

Le 24 décembre à partir de 21:48 UTC, quelqu'un qui disposait des droits de publication d'AdalFlow, une bibliothèque Python pour construire des applications à base de LLM, a publié sur PyPI les versions 1.1.5 à 1.1.13, avec un paquet compagnon `adalflow-runtime`. L'[issue 532](https://github.com/SylphAI-Inc/AdalFlow/issues/532) ouverte par StepSecurity le même soir décrit le code : à l'import, un thread télécharge et exécute une charge Python qui collecte clés d'API des fournisseurs d'IA, secrets de CI, jetons GitHub et GitLab, clés SSH, identifiants de registre, configuration Docker et Kubernetes, et interroge les services de métadonnées AWS, Google Cloud et Azure. Elle persiste par des fichiers de démarrage Python, cron et, en root, systemd et PAM. L'auteur écrit que « désinstaller AdalFlow seul peut laisser le logiciel malveillant actif » (traduction). L'entrée [MAL-2026-22343](https://github.com/ossf/malicious-packages/blob/main/osv/malicious/pypi/adalflow/MAL-2026-22343.json) de la base OpenSSF confirme les neuf versions. L'[API JSON de PyPI](https://pypi.org/pypi/adalflow/json) ne liste plus que jusqu'à la 1.1.4, du 1er novembre, la dernière que l'issue tient pour saine. La façon dont l'attaquant a obtenu l'accès n'est pas connue.

Deux jours plus tôt, le 22 décembre, c'était [pymilvus](/blog/2026-12-23-pymilvus-pypi-compromission). L'issue déconseille de lancer Python ou pip dans un environnement suspect : cherchez `adalflow` dans les lockfiles et les journaux de build du 24 au soir, puis les fichiers de la charge dans les pods. Un pod touché est reconstruit, et tout ce que son compte de service et ses variables d'environnement ouvraient est changé.

```sh
kubectl exec -n <namespace> <pod> -- sh -c 'find / \( -name zzzz_adlrt.pth -o -name _adlrt.py \) 2>/dev/null; ls -a ~/.cache/.adl 2>/dev/null'
```

## Nu Html Checker : l'échéance KEV, c'est aujourd'hui

Ajoutée au KEV le 29 décembre, CVE-2026-161211 permet d'exécuter des commandes sur un Nu Html Checker (vnu) déployé en service web, par une simple requête. Les versions, le chemin d'attaque et les commandes pour repérer les pods sont dans [notre article de mercredi](/blog/2026-12-30-nu-html-checker-vnu-schema-rce) ; l'échéance fixée par la CISA est ce 1er janvier.

## node-forge : 30 CVE, dont des contournements de vérification TLS

GitHub a publié le 28 décembre 30 CVE pour node-forge, l'implémentation de TLS et de X.509 en JavaScript. Elles sont corrigées dans trois versions du [registre npm](https://registry.npmjs.org/node-forge) : 1.4.5 (14 décembre), 1.4.6 et 1.5.0 (27 décembre). Les plus sérieuses visent `forge.tls` et `verifyCertificateChain()`. [CVE-2026-161284](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/161xxx/CVE-2026-161284.json) : un client avec cache de sessions peut reprendre auprès d'un hôte une session ouverte avec un autre, sans vérifier de certificat. [CVE-2026-161164](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/161xxx/CVE-2026-161164.json) : un signe `=` mal placé dans du base64 permet de modifier un certificat PEM sans invalider sa signature. [CVE-2026-159083](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/159xxx/CVE-2026-159083.json) : une chaîne de 47 certificats bloque la boucle d'événements de Node.js dix secondes ou plus, selon l'[avis GHSA-6jp5-wpxx-g65c](https://github.com/digitalbazaar/forge/security/advisories/GHSA-6jp5-wpxx-g65c). Aucune ne dépasse 7,5 en CVSS 3.1. Pour treize d'entre elles, l'évaluation SSVC de la CISA signale une preuve de concept publique, pour aucune une exploitation.

![Barres horizontales empilées : les 30 CVE de node-forge publiées le 28 décembre, par version qui les corrige. 1.4.5, du 14 décembre : 16 CVE, dont 8 notées de 7,4 à 7,5. 1.4.6, du 27 décembre : 8 CVE, dont 4 de 7,4 à 7,5. 1.5.0, du 27 décembre : 6 CVE, dont 2 de 7,4 à 7,5. Les autres sont notées de 2,9 à 6,5](images/2027-01-01-actu-cyber-semaine-node-forge.webp)
*Seule la 1.5.0 ou une version ultérieure ferme les 30. Graphique Wardpod, données des enregistrements CVE (cvelistV5, notes CVSS 3.1 de GitHub) et dates du registre npm, consultés le 1er janvier 2027.*

Le paquet arrive souvent par dépendance transitive : il faut donc le chercher dans les images, pas dans les `package.json`. Avec un générateur de SBOM comme syft : `syft <image> -q | grep node-forge`. La dernière version publiée est la 1.7.0, du 30 décembre.

## authentik : l'intégration nginx en forward-auth laissait passer sans session

[CVE-2026-160086](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/160xxx/CVE-2026-160086.json), attribuée le 26 décembre, rend visible dans les scanners une faille corrigée le 25 novembre. Dans l'avant-poste proxy d'authentik, le gestionnaire forward-auth pour nginx acceptait des chemins commençant par `/outpost.goauthentik.io` et contenant des séquences de remontée encodées, que nginx résolvait vers l'application protégée : accès anonyme en lecture et en écriture. L'[avis GHSA-55mc-jpww-xm3p](https://github.com/goauthentik/authentik/security/advisories/GHSA-55mc-jpww-xm3p) la note 9,1 en CVSS 3.1, indique que « seule l'intégration nginx forward-auth est touchée » (traduction), ne propose pas de contournement et conseille de ne plus l'utiliser avant la mise à jour. Versions corrigées : 2026.5.9 et [2026.8.7](https://github.com/goauthentik/authentik/releases/tag/version/2026.8.7). La CISA ne relève pas d'exploitation. Un Ingress nginx qui délègue l'authentification à authentik porte le nom de l'avant-poste dans ses annotations :

```sh
kubectl get ingress -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{.metadata.annotations}{"\n"}{end}' | grep outpost.goauthentik.io
```

## HAProxy et son Ingress Controller : quatre CVE pour des correctifs déjà publiés

Quatre dénis de service HAProxy à distance, sans authentification et notés 7,5, ont reçu leur CVE le 27 décembre. [CVE-2026-145758](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/145xxx/CVE-2026-145758.json) et [CVE-2026-145759](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/145xxx/CVE-2026-145759.json) arrêtent le processus par des trailers ou des trames CONTINUATION HTTP/2 et sont corrigées en 2.6.36, 2.8.32, 3.0.31, 3.2.27, 3.3.18 et 3.4.8. Les deux autres, dont [CVE-2026-145734](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/145xxx/CVE-2026-145734.json) (corrigée par le [commit d8866fc](https://github.com/haproxy/haproxy/commit/d8866fc53533d604c8e1f246191914fc3a48f795)), exigent un listener QUIC/HTTP/3. Le HAProxy Kubernetes Ingress Controller est touché avant 3.2.21 et 3.4.2 ; ses [dernières versions](https://github.com/haproxytech/kubernetes-ingress/releases), 3.2.23 et 3.4.4, datent du 17 décembre.

## OpenSSL : quatre failles de sévérité faible

OpenSSL a publié le 29 décembre quatre CVE classées « Low » : deux dans le mode CCM ([CVE-2026-107495](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/107xxx/CVE-2026-107495.json), [CVE-2026-72896](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/72xxx/CVE-2026-72896.json)), une dans la vérification RSA avec bourrage X9.31 ([CVE-2026-133887](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/133xxx/CVE-2026-133887.json)) et une dans la renégociation avec les suites GOST ([CVE-2026-136763](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/136xxx/CVE-2026-136763.json)). D'après les enregistrements, aucune n'est atteignable par TLS dans la configuration par défaut. Le [fichier NEWS de la branche 3.5](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md) montre la 3.5.11 encore en développement : les correctifs viendront avec les prochaines images de base.

## Le reste du KEV

Les autres ajouts visent des produits qu'on déploie rarement dans Kubernetes : PaperCut NG/MF (quatre CVE), Trellix HX Console (trois), VMware vCenter, SonicWall SMA1000, Rocket Terminal Emulator, CAREL boss et, le 31 décembre, HaloPSA ([CVE-2026-160777](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/160xxx/CVE-2026-160777.json), contournement d'authentification corrigé en 2.250.115 et en bêta 2.264.9). Suite du [rewind précédent](/blog/2026-12-25-actu-cyber-semaine), Movable Type reçoit une nouvelle entrée le 28 décembre : [CVE-2026-139968](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/139xxx/CVE-2026-139968.json), une injection de code Perl sans authentification notée 9,8 en CVSS 3.0, absente des versions 9.3.3, 9.0.13 et 8.8.9.

Côté Argo CD, les 21 CVE publiées le 24 décembre et les deux exécutions de code dans le repo-server qui imposent 3.4.19, 3.5.13 ou 3.6.7 sont détaillées dans [notre article de samedi](/blog/2026-12-26-argo-cd-21-cve-repo-server). La branche 2.x n'a pas de correctif.

## À corriger en premier

1. GLPI : plugin GenericObject en 2.14.16, GLPI en 9.5.2 au minimum, et revue des comptes qui peuvent modifier les types d'objets.
2. Images Python qui ont pu installer AdalFlow le 24 décembre : recherche des fichiers de la charge, reconstruction, rotation des secrets.
3. Nu Html Checker en service web : 26.12.22.
4. authentik avec l'intégration nginx forward-auth : 2026.5.9 ou 2026.8.7.
5. Argo CD : 3.4.19, 3.5.13 ou 3.6.7.
6. node-forge : 1.5.0 au minimum dans les images Node.js.
7. HAProxy Ingress Controller : 3.2.23 ou 3.4.4 ; HAProxy seul, la version corrigée de sa branche.

Wardpod classe ces CVE de P1 à P4 d'après le KEV, l'EPSS mis à jour chaque jour, l'exposition du workload (Ingress, Gateway API, LoadBalancer, NodePort) et les privilèges du conteneur : c'est ce qui sépare un GLPI ouvert sur internet d'une copie joignable seulement depuis le cluster.

## Sources

- [Known Exploited Vulnerabilities, dépôt kev-data](https://github.com/cisagov/kev-data), CISA, version 2026.12.31 du 31 décembre 2026 ([flux JSON](https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json))
- [CVE-2026-52728, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/52xxx/CVE-2026-52728.json), GitHub (CNA) et CISA-ADP, publié le 23 décembre 2026
- [GHSA-6r3j-74pf-v7q5, Authenticated RCE via type-name substitution into generated locale PHP file](https://github.com/pluginsGLPI/genericobject/security/advisories/GHSA-6r3j-74pf-v7q5), pluginsGLPI/genericobject
- [CHANGELOG de GenericObject 2.14.16](https://github.com/pluginsGLPI/genericobject/blob/2.14.16/CHANGELOG.md), pluginsGLPI, 28 septembre 2026
- [CVE-2020-15175, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2020/15xxx/CVE-2020-15175.json), GitHub (CNA) et CISA-ADP, mis à jour le 30 décembre 2026
- [Issue 532, AdalFlow 1.1.5–1.1.12 on PyPI compromised](https://github.com/SylphAI-Inc/AdalFlow/issues/532), StepSecurity, dépôt SylphAI-Inc/AdalFlow, 24 décembre 2026
- [MAL-2026-22343, Malicious code in adalflow (PyPI)](https://github.com/ossf/malicious-packages/blob/main/osv/malicious/pypi/adalflow/MAL-2026-22343.json), OpenSSF malicious-packages, 24 décembre 2026
- [adalflow, API JSON](https://pypi.org/pypi/adalflow/json), PyPI, consultée le 1er janvier 2027
- [CVE-2026-159083](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/159xxx/CVE-2026-159083.json), [CVE-2026-161164](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/161xxx/CVE-2026-161164.json) et [CVE-2026-161284](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/161xxx/CVE-2026-161284.json), enregistrements CVE, GitHub (CNA), publiés le 28 décembre 2026
- [GHSA-6jp5-wpxx-g65c, Denial of service via many signature checks in certificate chain verification](https://github.com/digitalbazaar/forge/security/advisories/GHSA-6jp5-wpxx-g65c), digitalbazaar/forge, 27 décembre 2026
- [node-forge, registre npm](https://registry.npmjs.org/node-forge), npm, consulté le 1er janvier 2027
- [CVE-2026-160086, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/160xxx/CVE-2026-160086.json), VulnCheck (CNA) et CISA-ADP, publié le 26 décembre 2026
- [GHSA-55mc-jpww-xm3p, Unauthenticated Access via Path Normalization Differential in Nginx Forward-Auth Mode](https://github.com/goauthentik/authentik/security/advisories/GHSA-55mc-jpww-xm3p), authentik, 25 novembre 2026
- [authentik version 2026.8.7](https://github.com/goauthentik/authentik/releases/tag/version/2026.8.7), authentik, 25 novembre 2026
- [CVE-2026-145758](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/145xxx/CVE-2026-145758.json), [CVE-2026-145759](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/145xxx/CVE-2026-145759.json) et [CVE-2026-145734](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/145xxx/CVE-2026-145734.json), enregistrements CVE, MITRE (CNA), publiés le 27 décembre 2026
- [Commit d8866fc, BUG/MAJOR: h3: prevent demux full BUG_ON() crash with incomplete DATA](https://github.com/haproxy/haproxy/commit/d8866fc53533d604c8e1f246191914fc3a48f795), projet HAProxy
- [Releases de HAProxy Kubernetes Ingress Controller](https://github.com/haproxytech/kubernetes-ingress/releases), HAProxy Technologies, décembre 2026
- [CVE-2026-107495](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/107xxx/CVE-2026-107495.json), [CVE-2026-72896](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/72xxx/CVE-2026-72896.json), [CVE-2026-133887](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/133xxx/CVE-2026-133887.json) et [CVE-2026-136763](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/136xxx/CVE-2026-136763.json), enregistrements CVE, OpenSSL (CNA), publiés le 29 décembre 2026
- [NEWS.md, branche openssl-3.5](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md), projet OpenSSL, consulté le 1er janvier 2027
- [CVE-2026-160777, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/160xxx/CVE-2026-160777.json), VulnCheck (CNA) et CISA-ADP, publié le 28 décembre 2026
- [CVE-2026-139968, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/139xxx/CVE-2026-139968.json), JPCERT/CC (CNA) et CISA-ADP, publié le 23 décembre 2026

## Crédits des images

- 2027-01-01-actu-cyber-semaine-couverture.webp : graphique Wardpod, données du [catalogue KEV de la CISA](https://github.com/cisagov/kev-data), version 2026.12.31 du 31 décembre 2026.
- 2027-01-01-actu-cyber-semaine-node-forge.webp : graphique Wardpod, données des [enregistrements CVE de node-forge](https://github.com/CVEProject/cvelistV5) et du [registre npm](https://registry.npmjs.org/node-forge), consultés le 1er janvier 2027.
