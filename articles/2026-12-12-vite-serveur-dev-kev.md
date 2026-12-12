---
title: "Vite au KEV : un serveur de dev exposé suffit pour exécuter du code"
description: "CVE-2026-140097 touche le serveur de développement de Vite lancé avec --host. La CISA la dit exploitée. Versions corrigées et recherche dans un cluster."
image: "images/2026-12-12-vite-kev-couverture.webp"
---

![Schéma en trois étapes : un attaquant sans identifiants envoie une requête HTTP qui traverse un Ingress ou un Service LoadBalancer ou NodePort jusqu'à un pod qui fait tourner vite --host sur le port 5173. Deux flèches partent du pod : lecture de fichiers hors de la liste server.fs, et code exécuté par l'eval de new Worker et import.meta.glob dans le processus Node.js. Sous le schéma : vite build et un serveur de dev resté sur localhost ne sont pas touchés ; versions corrigées 6.4.6, 7.3.8, 8.1.7, 8.2.6, 8.3.7 et vite-plus 1.5.1](images/2026-12-12-vite-kev-couverture.webp)
*Le chemin d'exploitation de CVE-2026-140097. Schéma Wardpod d'après l'avis GHSA-p4f5-76q4-ffq7, l'enregistrement CVE et le catalogue KEV de la CISA (version 2026.12.11).*

La CISA a ajouté le 11 décembre CVE-2026-140097, une faille du serveur de développement de Vite, à son [catalogue des vulnérabilités exploitées](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-140097). Une requête HTTP sans compte suffit à lire des fichiers et à exécuter du code dans le processus Node.js. Dans un cluster, la question est simple : avez-vous un pod qui lance `vite` en mode développement et qui répond derrière un Service ou un Ingress ? Les environnements de preview par branche et les conteneurs de démo montés à la va-vite sont les premiers candidats.

## Ce que fait la faille

L'[avis du projet, GHSA-p4f5-76q4-ffq7](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7), décrit deux modules virtuels du plugin de résolution, `__vite-browser-external:<suffixe>` et `__vite-optional-peer-dep:<suffixe>`. Le code JavaScript qu'ils génèrent contient l'identifiant de module, tiré de l'URL de la requête, sans échappement. N'importe quel suffixe peut donc injecter du code dans ces modules.

Vite fait confiance à ce code généré, ce qui donne deux conséquences selon l'avis. D'abord, un fichier importé par le module injecté devient autorisé par le contrôle `server.fs`, et peut ensuite être téléchargé par `/@fs/` : la preuve de concept de l'avis lit ainsi un fichier hors de la liste autorisée. Ensuite, Vite passe par `eval` pour extraire les valeurs de `new Worker` et `import.meta.glob`, et le code injecté s'exécute alors côté serveur. Vite bloque quelques noms comme `exports` et `require`, mais l'avis écrit que « this is not a security boundary » (ce n'est pas une frontière de sécurité) et donne un contournement par `globalThis.process.getBuiltinModule`.

L'avis crédite quatre rapporteurs, g2hsec, spansh, martinpriest et zooyeon, et précise : « This report was submitted with AI assistance » (le rapport a été soumis avec l'aide d'une IA).

## Qui est touché, et qui ne l'est pas

D'après l'[enregistrement CVE publié le 30 novembre par GitHub](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/140xxx/CVE-2026-140097.json), sont touchés le paquet npm `vite` de 4.0.0 jusqu'à 6.4.6, 7.3.8, 8.1.7, 8.2.5 et 8.3.7 exclus selon la branche, et `vite-plus` avant 1.5.1. Note CVSS 4.0 du CNA : 9,1, réseau, sans privilège ni interaction, avec une condition d'attaque (`AT:P`).

Cette condition est écrite dans l'avis : seules les applications qui exposent explicitement le serveur de dev au réseau, avec `--host` ou l'option `server.host`, sont concernées. La [documentation de Vite](https://github.com/vitejs/vite/blob/v8.3.7/docs/config/server-options.md) donne `'localhost'` comme valeur par défaut de `server.host` et 5173 comme port par défaut. Dans un conteneur, un serveur qui n'écoute que sur localhost n'est pas joignable par un Service : tout serveur de dev Vite que vous atteignez à travers Kubernetes a donc été lancé avec `--host` ou équivalent, et entre dans le périmètre.

Ne sont pas concernés, selon le texte de l'avis qui ne parle que du serveur de développement : les fichiers produits par `vite build` et servis par nginx ou un CDN, et les postes où `vite` tourne sur localhost.

## Pourquoi la traiter avant d'autres 9 sur 10

La CISA a fixé l'échéance au 14 décembre pour les agences fédérales et demande un examen forensique (`forensicTriage: Yes` dans le [flux JSON du catalogue](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json), version 2026.12.11). Le champ sur l'usage par des rançongiciels est à « Unknown ». Dans l'enregistrement CVE, l'évaluation SSVC ajoutée par la CISA le 11 décembre indique une exploitation « active », une attaque automatisable et un impact technique « total ». Ni la fiche de la CISA ni l'avis du projet ne décrivent les attaques observées.

L'EPSS, lu sur l'[API de FIRST](https://api.first.org/data/v1/epss?cve=CVE-2026-140097&scope=time-series), est resté à 1,83 % du 1er au 9 décembre, puis est passé à 2,33 % le 10 décembre, veille de l'ajout au KEV. Le 11 décembre, il vaut 2,33 % et place la CVE au 84,4e centile. Le score bas ne doit pas faire attendre : le KEV constate une exploitation, l'EPSS ne donne qu'une probabilité.

![Barres de la probabilité EPSS de CVE-2026-140097 du 1er au 11 décembre 2026 : 1,83 % chaque jour du 1er au 9 décembre en bleu, puis 2,33 % les 10 et 11 décembre en orange, avec la mention d'une hausse le 10 décembre, veille de l'ajout au KEV](images/2026-12-12-vite-kev-epss.webp)
*Probabilité d'exploitation EPSS de CVE-2026-140097 du 1er au 11 décembre 2026. Graphique Wardpod, données FIRST EPSS du 11 décembre 2026.*

Ce n'est pas la première faille de Vite au catalogue : CVE-2025-31125, une lecture de fichiers non autorisés par `?inline&import` ou `?raw?import`, y est [entrée le 22 janvier 2026](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json). Les serveurs de dev Vite exposés sont donc une cible connue.

Les correctifs existent depuis un mois. Le [registre npm](https://registry.npmjs.org/vite) date du 9 novembre 2026 les versions 6.4.6, 7.3.8, 8.1.7 et 8.3.7. Pour la branche 8.2, le dépôt a bien une étiquette v8.2.5, mais le registre ne publie pas cette version : il passe de 8.2.4 à 8.2.6, publiée le même jour, et le [journal des modifications de 8.2.6](https://github.com/vitejs/vite/blob/v8.2.6/packages/vite/CHANGELOG.md) contient la mise à jour de Rolldown, la dépendance qui porte le correctif sur la branche 8 selon l'avis. Visez 8.2.6 sur cette branche. La dernière version publiée est 8.4.2 (8 décembre), et la branche 8.4 n'apparaît pas dans les plages touchées.

## Que faire dans un cluster

Repérez d'abord les pods qui lancent un serveur de dev. La commande lue par `kubectl` ne montre que ce qui est écrit dans le manifeste ; un `CMD ["npm", "run", "dev"]` dans l'image n'y apparaît pas, d'où la seconde étape.

```sh
kubectl get pods -A -o json | jq -r '
  .items[] | . as $p | .spec.containers[]
  | select(((.command // []) + (.args // []) | join(" ")) | test("vite|run dev|pnpm dev|yarn dev"))
  | "\($p.metadata.namespace)/\($p.metadata.name)\t\(.name)\t\(.image)"'
```

Cherchez ensuite les Services qui publient le port par défaut, et leur type :

```sh
kubectl get svc -A -o json | jq -r '
  .items[] | select(any(.spec.ports[]; .port == 5173 or .targetPort == 5173))
  | "\(.metadata.namespace)/\(.metadata.name)\t\(.spec.type)"'
```

Puis vérifiez la version de `vite` présente dans les images de ces workloads :

```sh
trivy image --scanners vuln registre.example.com/front-preview:main | grep CVE-2026-140097
```

Une image de production construite en plusieurs étapes, qui ne garde que le résultat de `vite build`, ne contient en général pas le paquet `vite` : si `trivy` le trouve dans une image servie en production, c'est le signe que le serveur de dev y tourne, ou que les dépendances de développement y sont restées. Dans les dépôts, `npm ls vite` donne la version résolue.

Mettez à jour vers 6.4.6, 7.3.8, 8.1.7, 8.2.6, 8.3.7 ou 8.4.x, et `vite-plus` vers 1.5.1. Si un environnement ne peut pas être reconstruit tout de suite, retirez son exposition : supprimez la règle d'Ingress ou repassez le Service en `ClusterIP` le temps de la mise à jour. L'avis ne propose pas d'autre contournement.

Comme la CISA demande un examen forensique, traitez tout serveur de dev Vite vulnérable qui était joignable comme potentiellement compromis : le code injecté s'exécute avec les droits du processus, donc avec les variables d'environnement du pod et le jeton de compte de service s'il est monté. Regardez dans les journaux de votre contrôleur d'Ingress les requêtes vers `__vite-browser-external` ou `__vite-optional-peer-dep` (des requêtes légitimes en contiennent aussi, ce sont les suffixes avec guillemets ou parenthèses qui doivent alerter), et faites tourner les secrets que ces pods pouvaient lire.

Wardpod place en P1 une CVE au KEV quand le workload qui la porte est exposé par un Ingress, une Gateway API, un LoadBalancer ou un NodePort ; sa recherche par nom ou par purl dans les SBOM (`pkg:npm/vite`) liste les images qui embarquent le paquet sur tous les clusters, avec leur version.

## Sources

- [Remote code execution using `__vite-browser-external` virtual module, GHSA-p4f5-76q4-ffq7](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7), projet Vite
- [CVE-2026-140097, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/140xxx/CVE-2026-140097.json), GitHub (CNA) et CISA-ADP, publié le 30 novembre 2026, mis à jour le 12 décembre 2026
- [Known Exploited Vulnerabilities Catalog, flux JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json), CISA, version 2026.12.11 du 11 décembre 2026
- [Fiche CVE-2026-140097 du catalogue KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-140097), CISA
- [EPSS de CVE-2026-140097, série temporelle](https://api.first.org/data/v1/epss?cve=CVE-2026-140097&scope=time-series), FIRST, données du 11 décembre 2026
- [Server Options, documentation de Vite 8.3.7](https://github.com/vitejs/vite/blob/v8.3.7/docs/config/server-options.md), projet Vite
- [CHANGELOG de Vite 8.2.6](https://github.com/vitejs/vite/blob/v8.2.6/packages/vite/CHANGELOG.md), projet Vite, 9 novembre 2026
- [Paquet vite, registre npm](https://registry.npmjs.org/vite), npm

## Crédits des images

- 2026-12-12-vite-kev-couverture.webp : schéma Wardpod, d'après l'avis GHSA-p4f5-76q4-ffq7, l'enregistrement CVE-2026-140097 et le catalogue KEV de la CISA (version 2026.12.11).
- 2026-12-12-vite-kev-epss.webp : graphique Wardpod, données FIRST EPSS du 11 décembre 2026 ([API EPSS](https://api.first.org/data/v1/epss?cve=CVE-2026-140097&scope=time-series)).
