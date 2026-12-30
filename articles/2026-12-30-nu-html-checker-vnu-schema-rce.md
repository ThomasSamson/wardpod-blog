---
title: "Le validateur HTML vnu exécutait les schémas qu'on lui envoyait"
description: "CVE-2026-161211 : un Nu Html Checker en service web exécute du code sur simple requête. Exploitée selon la CISA, corrigée en 26.12.22, échéance le 1er janvier."
image: "images/2026-12-30-nu-html-checker-couverture.webp"
---

![Frise chronologique de la CVE-2026-161211 du Nu Html Checker. 22 décembre 2026 : version 26.12.22 et avis GHSA-h42g-x9f9-rgvr. 23 décembre : l'évaluation SSVC de la CISA note une exploitation active. 28 décembre : publication de l'identifiant CVE par le CNA GitHub. 29 décembre : ajout au catalogue CISA KEV. 1er janvier 2027 : échéance fixée par la CISA](images/2026-12-30-nu-html-checker-couverture.webp)
*De la version corrective à l'échéance fixée par la CISA, du 22 décembre 2026 au 1er janvier 2027. Graphique Wardpod, données de l'avis GitHub GHSA-h42g-x9f9-rgvr, de l'enregistrement CVE et du catalogue CISA KEV, consultés le 30 décembre 2026.*

Le Nu Html Checker, alias vnu, est le moteur qui vérifie la conformité des documents HTML, CSS et SVG. On peut l'utiliser en ligne de commande, mais aussi le faire tourner soi-même comme service web, par exemple avec l'image Docker du projet. Jusqu'à la version 26.12.22, une requête HTTP sans authentification suffisait à lui faire exécuter des commandes. La CISA a ajouté la faille, CVE-2026-161211, à son [catalogue KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-161211) le 29 décembre, avec une échéance au 1er janvier 2027. Si vous avez un pod vnu joignable par d'autres que vous, il passe avant le reste de la liste.

## Ce que permettait la requête

D'après l'[avis de sécurité du projet](https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr), publié le 22 décembre, le service web acceptait dans ses paramètres `schema` et `preset` n'importe quelle URL de schéma, y compris une URL `data:` qui transporte le schéma dans la requête elle-même. Le checker téléchargeait et compilait ce schéma. Un schéma Schematron était transformé en XSLT puis exécuté par Saxon 9.1, embarqué avec ses fonctions d'extension Java actives : l'attaquant pouvait appeler `Runtime.exec()` et lancer des commandes avec les droits de l'utilisateur du service. La fonction XSLT `unparsed-text()` permettait aussi de lire les fichiers locaux accessibles à cet utilisateur.

L'avis note le score CVSS 3.1 à 9,8, vecteur `AV:N/AC:L/PR:N/UI:N`, une note reprise par l'[enregistrement CVE](https://www.cve.org/CVERecord?id=CVE-2026-161211) publié le 28 décembre par GitHub, autorité de numérotation pour cette faille.

![Schéma du chemin d'attaque : un client non authentifié envoie un paramètre schema ou preset contenant une URL, y compris data:. La requête passe par un Ingress, un LoadBalancer ou un NodePort, atteint le pod vnu qui écoute sur le port 8888 avec une image sans instruction USER, donc en root par défaut. Le schéma Schematron est compilé en XSLT et exécuté par Saxon 9.1, qui appelle Java Runtime.exec(). La lecture de fichiers locaux est aussi possible via unparsed-text(). En bas, le correctif de 26.12.22 et le contournement par filtrage au proxy](images/2026-12-30-nu-html-checker-exposition.webp)
*Le chemin d'une requête piégée, de l'exposition du service jusqu'à l'exécution de commande. Graphique Wardpod, d'après l'avis GHSA-h42g-x9f9-rgvr et le Dockerfile du dépôt validator/validator, consultés le 30 décembre 2026.*

## Qui est touché, et qui ne l'est pas

Sont touchés les déploiements en service web : la classe `nu.validator.servlet.Main`, le fichier `vnu.war` déployé dans un conteneur de servlets, et l'image Docker. L'avis liste deux paquets, `nu.validator:validator` sur Maven et `vnu-jar` sur npm, toutes versions antérieures à 26.12.22.

Deux nuances. L'artefact Maven déclare une dépendance Saxon-HE qui refuse les appels Java : avec lui, pas d'exécution de commande, mais la lecture de fichiers reste possible. Et la ligne de commande n'est pas touchée tant que c'est l'opérateur qui choisit les schémas : un job de CI qui lance `vnu` sur des fichiers du dépôt n'est pas concerné. Il le devient si un service transmet à la CLI, ou à la classe `SimpleDocumentValidator`, une URL de schéma fournie par un utilisateur.

## Pourquoi la traiter avant le reste

L'exploitation est confirmée par la CISA : l'enregistrement CVE porte une évaluation SSVC de la CISA datée du 23 décembre qui classe l'exploitation comme « active », la faille comme automatisable et l'impact technique comme total, avant même la publication de l'identifiant. L'[entrée du KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-161211) renvoie en plus aux exigences de triage forensique de la CISA.

Le score [EPSS](https://api.first.org/data/v1/epss?cve=CVE-2026-161211) du 29 décembre n'est que de 0,030, au 88e centile. Pour une CVE publiée la veille, ce chiffre dit surtout que le modèle manque encore de données ; il ne contredit pas la CISA.

Reste l'exposition. Le Dockerfile du projet fait écouter le service sur `0.0.0.0`, port 8888, et ne contient aucune instruction `USER` : sans `securityContext` qui le force, le processus Java tourne en root dans le conteneur. Un vnu publié par un Ingress pour qu'une équipe éditoriale s'en serve depuis un navigateur cumule les deux critères qui comptent, accès sans authentification depuis internet et exécution de code.

## Dans le cluster

Commencez par retrouver les pods qui utilisent l'image officielle ou une image maison qui embarque vnu :

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{range .spec.containers[*]}{.image}{" "}{end}{"\n"}{end}' \
  | grep -iE 'validator|vnu'
```

Une image maison peut porter un autre nom : si vous avez des SBOM, cherchez les purl `pkg:maven/nu.validator/validator` et `pkg:npm/vnu-jar`. Pour lire la version réellement présente dans un pod, l'image officielle récente fournit un script `vnu` ; sur une image plus ancienne, appelez le jar directement :

```sh
kubectl exec -n <namespace> <pod> -- java -jar /vnu.jar --version
```

Vérifiez ensuite si le service sort du cluster :

```sh
kubectl get ingress -A | grep -iE 'validator|vnu'
kubectl get svc -A -o wide | grep -iE 'validator|vnu'
```

Attention au registre : sur `ghcr.io/validator/validator`, les seuls tags de version sont 21.7.10, 23.4.10, 23.4.11 et 24.10.17, tous antérieurs au correctif. Seul `latest` est reconstruit à chaque build de la branche principale, à partir du `vnu.jar` de la dernière release ; la [page du paquet](https://github.com/validator/validator/pkgs/container/validator) l'indiquait publié il y a huit jours le 30 décembre, soit le 22. Un déploiement épinglé sur 24.10.17 reste donc vulnérable. Récupérez `latest`, contrôlez sa version, puis épinglez son digest plutôt que le tag :

```sh
docker run --rm ghcr.io/validator/validator:latest vnu --version
```

Côté npm, `vnu-jar` [26.12.22](https://www.npmjs.com/package/vnu-jar) est en ligne depuis le 22 décembre. La correction retire Saxon, désactive Schematron dans le jing embarqué et limite le service aux schémas chargés au démarrage : un appel qui passait un schéma Schematron personnalisé à `--schema` ne fonctionnera plus.

Si la mise à jour doit attendre, l'avis propose deux contournements : ne pas exposer le service à des clients non fiables, ou placer devant un proxy qui rejette toute requête dont `schema` ou `preset` n'est ni vide ni égal à une valeur du fichier de presets, en filtrant les corps POST multipart comme les paramètres d'URL. Dans Kubernetes, le premier se traduit par la suppression de l'Ingress public et une NetworkPolicy qui n'autorise que les namespaces clients du service.

Enfin, l'avis demande de considérer comme potentiellement compromis tout serveur qui a été joignable de cette façon, de chercher dans les journaux d'accès des valeurs `schema` ou `preset` inconnues, en sachant que les corps POST n'y figurent généralement pas, et de changer tous les identifiants lisibles par l'utilisateur du service. Dans un pod, ajoutez à la liste le jeton du compte de service monté par défaut, ainsi que les secrets passés en variables d'environnement ou en volume.

Wardpod place une CVE comme celle-ci en P1 quand elle est au KEV et que le workload qui porte l'image est publié par un Ingress ou un LoadBalancer  ; un vnu joignable seulement depuis l'intérieur du cluster n'obtient pas la même priorité.

## Sources

- [GHSA-h42g-x9f9-rgvr, Remote code execution in the checker service through request-supplied schemas](https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr), projet validator, 22 décembre 2026
- [CVE-2026-161211, Nu Html Checker: Remote code execution in the checker service through request-supplied schemas](https://www.cve.org/CVERecord?id=CVE-2026-161211), CVE Program (CNA GitHub, ADP CISA), publié le 28 décembre 2026
- [Known Exploited Vulnerabilities Catalog, CVE-2026-161211](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-161211), CISA, ajout le 29 décembre 2026
- [Score EPSS de CVE-2026-161211](https://api.first.org/data/v1/epss?cve=CVE-2026-161211), FIRST, valeur du 29 décembre 2026
- [Release 26.12.22](https://github.com/validator/validator/releases/tag/26.12.22), projet validator, 22 décembre 2026
- [Dockerfile](https://github.com/validator/validator/blob/main/Dockerfile) et [workflow docker-push.yml](https://github.com/validator/validator/blob/main/.github/workflows/docker-push.yml), dépôt validator/validator, consultés le 30 décembre 2026
- [Paquet conteneur ghcr.io/validator/validator](https://github.com/validator/validator/pkgs/container/validator), GitHub, consulté le 30 décembre 2026
- [vnu-jar](https://www.npmjs.com/package/vnu-jar), registre npm, version 26.12.22 du 22 décembre 2026

## Crédits des images

- `2026-12-30-nu-html-checker-couverture.webp` : Wardpod, graphique réalisé à partir de l'avis GHSA-h42g-x9f9-rgvr, de l'enregistrement CVE-2026-161211 et du catalogue CISA KEV ([avis](https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr), [KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-161211))
- `2026-12-30-nu-html-checker-exposition.webp` : Wardpod, schéma réalisé à partir de l'avis GHSA-h42g-x9f9-rgvr et du [Dockerfile du projet](https://github.com/validator/validator/blob/main/Dockerfile)
