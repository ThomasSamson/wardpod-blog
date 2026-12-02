---
title: "Formulaires TYPO3 : un 6,3 sur 10 suffit pour entrer au KEV"
description: "CVE-2026-125160, fuite du chemin d'envoi des formulaires TYPO3, est exploitée. Versions corrigées, en-tête CSP pour nginx et contrôle de l'installeur."
image: images/2026-12-02-typo3-formulaires-kev-couverture.webp
---

![Barres horizontales des dix avis de sécurité TYPO3 du 17 novembre 2026 classés par score CVSS 4.0 : installeur sans authentification 9,4 ; traitement d'images 8,2 ; saturation du cache de pages 8,2 ; traversée de chemin Import/Export 7,7 ; médias en ligne dans la racine web 7,1 ; chemin d'envoi révélé par les formulaires 6,3, seule barre en orange car c'est la seule faille au catalogue KEV ; envoi de fichiers sans filtre MIME 6,3 ; contrôleur de téléchargement 6,3 ; redirection ouverte 5,3 ; SSRF du widget RSS 5,3. Une colonne indique si un compte est requis](images/2026-12-02-typo3-formulaires-kev-couverture.webp)
*La faille que la CISA dit exploitée est au milieu du classement. Graphique Wardpod, données des avis GitHub TYPO3/typo3 du 17 novembre 2026 et du catalogue KEV de la CISA (version 2026.11.30).*

Le 30 novembre, la CISA a inscrit CVE-2026-125160, une faille du Form Framework de TYPO3, dans son [catalogue KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), avec une échéance au 14 décembre pour les agences fédérales. Sa note CVSS 4.0 est de 6,3. Le même lot de correctifs, publié le 17 novembre, contient une faille de l'installeur notée 9,4 qui n'est pas au KEV. Si vous faites tourner un TYPO3 derrière un Ingress, la mise à jour corrige les deux, et un réglage nginx à faire dans le pod compte autant que la version.

## Ce que fait CVE-2026-125160

L'[avis GHSA-98gj-8653-gqjx](https://github.com/TYPO3/typo3/security/advisories/GHSA-98gj-8653-gqjx) (TYPO3-CORE-SA-2026-029) décrit le mécanisme. Les fichiers envoyés par les champs FileUpload et ImageUpload d'un formulaire sont rangés dans un sous-dossier au nom difficile à deviner, le même pendant toute la session du formulaire. Quand l'enregistrement d'un fichier échouait, par exemple parce que son nom dépassait la longueur permise par le système de fichiers, le message d'erreur brut s'affichait au visiteur. Il contenait le chemin de stockage, nom du dossier compris, et le répertoire temporaire d'envoi du serveur.

Avec ce chemin, un attaquant sans compte retrouve l'URL publique des fichiers qu'il vient d'envoyer. Si le formulaire accepte des fichiers que le navigateur exécute, comme du HTML, l'avis indique que cela peut mener à du cross-site scripting sur les serveurs qui n'appliquent pas au dossier d'envoi la Content-Security-Policy recommandée par TYPO3. L'avis écrit : « This vulnerability is known to be actively exploited » (la faille est activement exploitée). Il ne dit rien des attaques elles-mêmes, ce que relève aussi [The Hacker News](https://thehackernews.com/2026/12/hackers-exploit-rejetto-hfs-to-target.html).

Une autre faille du même lot ouvre la porte à ces fichiers. D'après l'[avis GHSA-9vwr-83hh-5qwf](https://github.com/TYPO3/typo3/security/advisories/GHSA-9vwr-83hh-5qwf) (CVE-2026-125163, CVSS 4.0 de 6,3), une liste de types MIME autorisés vide était traitée comme une absence de restriction : seules les extensions PHP étaient bloquées, et un visiteur anonyme pouvait déposer du HTML ou du SVG dans le dossier d'envoi, en général public. Cela arrive avec une définition de formulaire écrite à la main ou un formulaire où l'éditeur a décoché tous les types.

## Versions touchées et corrigées

Le paquet Composer touché est `typo3/cms-form`, dans les branches 10.4 à 14.3. Les versions corrigées sont 14.3.12 et 13.4.40 (LTS), et 12.4.52, 11.5.57 et 10.4.63 (ELTS). Sur [Packagist](https://packagist.org/packages/typo3/cms-core), `typo3/cms-core` 14.3.12 et 13.4.40 sont parues le 17 novembre. Les versions ELTS n'y sont pas : la dernière 12.4 publique y est la 12.4.45, du 14 avril 2026. Un site en 12.4 ou plus ancien ne reçoit donc ce correctif que par l'offre ELTS, ou en migrant vers 13.4 ou 14.3.

Le correctif de CVE-2026-125163 change le comportement : une liste de types MIME vide refuse désormais tout envoi, et chaque champ FileUpload ou ImageUpload doit déclarer au moins un type autorisé. L'avis cite un interrupteur, `security.form.allowUnrestrictedFileUploadMimeTypes`, qui rétablit l'ancien comportement, et le déconseille. Testez vos formulaires après la mise à jour plutôt que de le réactiver.

## L'installeur, l'autre urgence du lot

L'[avis GHSA-3x7g-4rhf-5r97](https://github.com/TYPO3/typo3/security/advisories/GHSA-3x7g-4rhf-5r97) (CVE-2026-119623, CVSS 4.0 de 9,4) porte sur l'installeur. Sur une instance déjà configurée, un fichier dont le nom commence par `FIRST_INSTALL`, posé dans la racine web publique ou à la racine du projet, réactivait l'installeur, accessible alors sans authentification. On pouvait y changer la connexion à la base et créer des comptes administrateur et mainteneur système, ce qui mène à l'exécution de code. L'[avis GHSA-9m29-4wg9-8v93](https://github.com/TYPO3/typo3/security/advisories/GHSA-9m29-4wg9-8v93) (CVE-2026-119622, 7,1) donne le moyen de poser ce fichier : n'importe quel utilisateur du backend, même sans montage de fichiers ni accès aux modules, pouvait créer un fichier de média en ligne dans la racine web, avec un nom en partie choisi.

Cette chaîne demande un compte backend, et aucune des deux failles n'est au KEV. Sur un site où des rédacteurs extérieurs ont un compte, ce prérequis pèse peu. L'avis de l'installeur cite aussi d'autres façons d'écrire dans la racine web, ainsi que les fichiers marqueurs oubliés ou restaurés depuis une sauvegarde. Dans Kubernetes, ajoutez le cas d'une racine web ou d'un `fileadmin` montés sur un volume persistant : un fichier qui y a été déposé survit au remplacement de l'image.

## Pourquoi c'est prioritaire

Le score CVSS ne place pas CVE-2026-125160 en tête : sept des dix avis du 17 novembre ont une note égale ou supérieure. Ce qui la fait passer devant, c'est l'exploitation confirmée par l'éditeur puis par la CISA, et le fait qu'elle ne demande aucun compte. L'EPSS ne l'aurait pas signalée non plus avant le KEV.

![Courbes de la probabilité EPSS de deux failles TYPO3 du 18 novembre au 1er décembre 2026 : CVE-2026-125160, exploitée, reste autour de 0,52 % jusqu'au 30 novembre puis passe à 1,12 % le 1er décembre ; CVE-2026-119623, l'installeur, oscille entre 0,67 % et 0,94 % et finit à 0,67 %. Une ligne verticale marque l'ajout au KEV le 30 novembre](images/2026-12-02-typo3-formulaires-kev-epss.webp)
*Probabilité d'exploitation EPSS de CVE-2026-125160 et CVE-2026-119623 du 18 novembre au 1er décembre 2026. Graphique Wardpod, données FIRST EPSS lues le 2 décembre 2026.*

Selon l'[API EPSS de FIRST](https://api.first.org/data/v1/epss?cve=CVE-2026-125160&scope=time-series), la probabilité de CVE-2026-125160 était de 0,52 % le 30 novembre, puis de 1,12 % (67e centile) le 1er décembre. [Celle de l'installeur](https://api.first.org/data/v1/epss?cve=CVE-2026-119623&scope=time-series) valait 0,67 % le même jour. Pendant les deux semaines entre l'avis et l'ajout au KEV, son EPSS est resté sous 1 %. Un tri sur le CVSS l'aurait placée derrière cinq autres avis du lot, un tri sur l'EPSS derrière l'installeur.

Le risque réel dépend de votre configuration. Il faut un formulaire public avec un champ d'envoi de fichiers, et un serveur qui sert le dossier d'envoi sans CSP restrictive. L'avis précise que le `fileadmin/.htaccess` livré par TYPO3 applique cette politique sous Apache, pour le stockage par défaut, et que les autres serveurs, nginx compris, doivent être configurés à la main. Une image qui associe nginx et PHP-FPM est dans ce cas, sauf si quelqu'un a ajouté l'en-tête.

## Que faire dans le cluster

Repérez d'abord les pods TYPO3. Les noms d'images ne disent pas toujours ce qu'elles contiennent ; si vos SBOM incluent les paquets Composer, cherchez aussi le purl `pkg:composer/typo3/cms-core`.

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.spec.containers[*].image}{"\n"}{end}' | grep -i typo3
```

Lisez la version installée depuis la racine du projet Composer (remplacez le chemin par celui de votre image) :

```sh
kubectl exec -n <namespace> <pod> -- sh -c 'cd <racine-du-projet> && php -r "require \"vendor/autoload.php\"; echo \Composer\InstalledVersions::getPrettyVersion(\"typo3/cms-core\"), PHP_EOL;"'
```

Reconstruisez l'image avec 14.3.12 ou 13.4.40, ou la version ELTS de votre branche, puis déployez. Ensuite, comme le demande l'avis de l'installeur, cherchez les fichiers marqueurs restants dans la racine du projet et la racine web publique, volumes compris :

```sh
kubectl exec -n <namespace> <pod> -- find <racine-du-projet> -maxdepth 2 -name 'FIRST_INSTALL*'
```

L'avis demande aussi de passer en revue les comptes backend administrateur et mainteneur système pour repérer ceux que personne ne connaît.

Si nginx sert le dossier d'envoi, ajoutez l'en-tête que TYPO3 pose sous Apache. Le fichier [resources-root-htaccess](https://github.com/TYPO3/typo3/blob/main/typo3/sysext/install/Resources/Private/FolderStructureTemplateFiles/resources-root-htaccess) du dépôt TYPO3 donne la règle générale, hors PDF et SVG qui ont chacun la leur :

```nginx
location ^~ /fileadmin/ {
    add_header Content-Security-Policy "default-src 'self'; script-src 'none'; style-src 'none'; object-src 'none'; sandbox;" always;
}
```

Une directive `add_header` dans un bloc `location` remplace celles héritées du bloc `server` : recopiez-y les autres en-têtes de sécurité que vous posez déjà. Vérifiez le résultat avec `curl -sI https://<site>/fileadmin/<un-fichier>`.

Wardpod classe une CVE du KEV en P1 quand l'image qui la contient tourne dans un workload publié par un Ingress, une Gateway ou un LoadBalancer ; un TYPO3 public en version non corrigée y tombe, malgré son 6,3.

## Sources

- [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), CISA, version 2026.11.30 du 30 novembre 2026
- [TYPO3 CMS - Information Disclosure in Form Framework, GHSA-98gj-8653-gqjx](https://github.com/TYPO3/typo3/security/advisories/GHSA-98gj-8653-gqjx), TYPO3, 17 novembre 2026
- [TYPO3 CMS - Unrestricted File Upload in Form Framework, GHSA-9vwr-83hh-5qwf](https://github.com/TYPO3/typo3/security/advisories/GHSA-9vwr-83hh-5qwf), TYPO3, 17 novembre 2026
- [TYPO3 CMS - Missing Authentication in Installer, GHSA-3x7g-4rhf-5r97](https://github.com/TYPO3/typo3/security/advisories/GHSA-3x7g-4rhf-5r97), TYPO3, 17 novembre 2026
- [TYPO3 CMS - Missing Authorization in Online Media Handling, GHSA-9m29-4wg9-8v93](https://github.com/TYPO3/typo3/security/advisories/GHSA-9m29-4wg9-8v93), TYPO3, 17 novembre 2026
- [Avis de sécurité du dépôt TYPO3/typo3](https://github.com/TYPO3/typo3/security/advisories), TYPO3, scores CVSS des dix avis du 17 novembre 2026
- [typo3/cms-core](https://packagist.org/packages/typo3/cms-core), Packagist, historique des versions
- [resources-root-htaccess](https://github.com/TYPO3/typo3/blob/main/typo3/sysext/install/Resources/Private/FolderStructureTemplateFiles/resources-root-htaccess), dépôt TYPO3/typo3
- [EPSS de CVE-2026-125160](https://api.first.org/data/v1/epss?cve=CVE-2026-125160&scope=time-series) et [de CVE-2026-119623](https://api.first.org/data/v1/epss?cve=CVE-2026-119623&scope=time-series), FIRST, données du 1er décembre 2026 lues le 2 décembre 2026
- [Hackers Exploit Rejetto HFS to Target Check Point Servers as CISA Flags Two Flaws](https://thehackernews.com/2026/12/hackers-exploit-rejetto-hfs-to-target.html), The Hacker News, décembre 2026

## Crédits des images

- 2026-12-02-typo3-formulaires-kev-couverture.webp : graphique Wardpod, données des avis GitHub TYPO3/typo3 du 17 novembre 2026 et du catalogue KEV de la CISA (version 2026.11.30).
- 2026-12-02-typo3-formulaires-kev-epss.webp : graphique Wardpod, données FIRST EPSS (https://api.first.org/data/v1/epss) du 18 novembre au 1er décembre 2026, lues le 2 décembre 2026.
