---
title: "L'actu cyber de la semaine du 18 au 25 décembre 2026"
description: "Grafana corrige une exécution de code ouverte aux Viewers et aux anonymes ; APISIX Ingress Controller 2.3.0 ferme un webhook qui livrait tous les Secrets."
image: "images/2026-12-25-actu-cyber-semaine-couverture.webp"
---

![Tableau des cinq événements de la semaine du 18 au 25 décembre 2026. Grafana, CVE-2026-142621, note 9,2 en CVSS 4.0, corrigée en 12.4.18 et de 13.0.16 à 13.4.1. APISIX Ingress Controller, CVE-2026-156462 et CVE-2026-156463, 8,5, corrigées en 2.3.0. Cluster API Provider Azure, quatre CVE dont CVE-2026-150035 à 9,9 en CVSS 3.1, corrigées en 1.26.3, 1.27.2 et 1.28.2. Gitea, 22 CVE dont CVE-2026-154311 à 9,4 selon CISA-ADP, corrigées en 28.5.0. Ces quatre lignes portent la pastille bleue « corrigée » et la mention « aucune exploitation (CISA) ». En dernière ligne, pymilvus 3.0.6, version malveillante publiée sur PyPI, retirée le 22 décembre à 08:02 UTC, remplacée par 3.0.7](images/2026-12-25-actu-cyber-semaine-couverture.webp)
*Les correctifs de la semaine et leur statut. Schéma Wardpod, d'après les enregistrements CVE (cvelistV5), les releases GitHub des projets, le catalogue KEV de la CISA (version 2026.12.23) et les notes de version de PyMilvus 3.0.7.*

Pour une fois, le catalogue KEV de la CISA n'a rien ajouté cette semaine qui tourne d'ordinaire dans un cluster. Le travail vient des correctifs : Grafana a publié le 22 décembre six versions qui ferment une exécution de code à la portée d'un simple Viewer, et APISIX Ingress Controller 2.3.0 corrige un webhook d'admission que n'importe quel pod pouvait appeler pour lire les Secrets de tous les namespaces. Les équipes qui pilotent des clusters Azure avec Cluster API ont quatre CVE notées de 8,5 à 9,9 à traiter.

## Grafana : un Viewer peut exécuter du code via les SQL expressions

[CVE-2026-142621](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/142xxx/CVE-2026-142621.json), publiée le 22 décembre par Grafana Labs, est une concurrence d'accès dans la fonction SQL expressions. Une expression SQL qui combine une CTE récursive et une requête groupée peut corrompre la mémoire du serveur, le faire tomber, et servir à exécuter du code avec les droits du processus Grafana. Le rôle Viewer suffit, et un visiteur anonyme aussi quand l'accès anonyme est activé avec ce rôle. Grafana la note 9,2 en CVSS 4.0. Les SQL expressions sont actives par défaut depuis Grafana 13.1.0 ; avant, seules les instances qui ont allumé le feature toggle `sqlExpressions` sont exposées, et le désactiver suffit à bloquer l'attaque, selon l'enregistrement. Le crédit de la découverte revient à OpenAI. L'évaluation SSVC de la CISA, dans le même enregistrement, ne relève pas d'exploitation au 22 décembre.

Les [releases GitHub de Grafana](https://github.com/grafana/grafana/releases) du 22 décembre, 12.4.18, 13.0.16, 13.1.13, 13.2.9, 13.3.4 et 13.4.1, corrigent toutes cette CVE. Elles ferment aussi [CVE-2026-130389](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/130xxx/CVE-2026-130389.json) (7,6), un XSS déclenché par un lien Explore qu'un attaquant sans compte peut fabriquer, et [CVE-2026-130388](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/130xxx/CVE-2026-130388.json) (7,1), qui permet à un Editor de devenir Admin d'un tableau de bord en le déplaçant dans un dossier qu'il administre. La [note de version 12.4.18](https://github.com/grafana/grafana/releases/tag/v12.4.18) liste cinq CVE, celle de 13.4.1 en liste sept. Pour retrouver les images concernées, avec celles des sections suivantes :

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.spec.containers[*].image}{"\n"}{end}' | grep -iE 'grafana|apisix|cluster-api-azure|capz|gitea'
```

## APISIX Ingress Controller : le webhook d'admission répondait à tout le cluster

Apache a publié le 23 décembre deux CVE pour APISIX Ingress Controller. [CVE-2026-156462](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/156xxx/CVE-2026-156462.json) touche les versions 2.1.0 à 2.2.0 : le webhook d'admission ne demande aucune authentification, et tout workload qui le joint par le réseau du cluster peut exécuter du code dans la passerelle APISIX et récupérer les Secrets de n'importe quel namespace, sans permission Kubernetes ni clé de l'Admin API. Le webhook est activé par défaut dans le chart Helm. La passerelle doit être en 3.15.0 ou plus en mode standalone, ou en 3.17.0 ou plus avec etcd. [CVE-2026-156463](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/156xxx/CVE-2026-156463.json), de 2.0.0 à 2.2.0 avec APISIX 3.17.0 à 3.21.0, laisse un utilisateur qui peut créer des Ingress ou des routes dans un namespace surveillé obtenir les secrets de la passerelle, dont la clé de l'Admin API. Les deux sont notées 8,5 en CVSS 4.0 par Apache, sans exploitation relevée par la CISA.

La [version 2.3.0](https://github.com/apache/apisix-ingress-controller/releases), publiée le 22 décembre, corrige les deux. Ses notes indiquent que les références `$secret://` et `$env://` sont désormais refusées dans les annotations d'Ingress et les filtres de route, et qu'il faut placer les valeurs secrètes dans un ApisixPluginConfig ou un PluginConfig avec `secretRef`. Un Ingress qui en contenait encore sera rejeté par le webhook, ou ses routes renverront 500 : prévoyez la migration avant la mise à jour. En attendant, Apache conseille de désactiver le webhook ou d'en restreindre l'accès par une NetworkPolicy. `kubectl get validatingwebhookconfigurations | grep -i apisix` indique s'il est installé.

## Cluster API Provider Azure : quatre façons de prendre l'identité d'un autre tenant

Le projet Kubernetes a publié le 18 décembre quatre CVE dans Cluster API Provider Azure (CAPZ), toutes liées à l'objet AzureClusterIdentity et corrigées en 1.26.3, 1.27.2 et 1.28.2 (ainsi qu'en 1.29.0). [CVE-2026-150035](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/150xxx/CVE-2026-150035.json) (9,9) : `allowedNamespaces` n'était vérifié que par deux contrôleurs, si bien qu'un utilisateur d'un namespace pouvait référencer l'identité d'un autre namespace et lire les identifiants recopiés dans les Secrets `<cluster>-aso-secret` et `<machine>-azure-json`, ou agir dans Azure sous cette identité. [CVE-2026-153059](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/153xxx/CVE-2026-153059.json) (9,6) : `spec.certPath` fait lire au contrôleur un fichier quelconque de son pod, y compris son jeton de ServiceAccount, qui lit et écrit les Secrets de tout le cluster de management. [CVE-2026-153060](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/153xxx/CVE-2026-153060.json) (9,9) ouvre l'accès à un Secret d'identifiants dans un autre namespace par `spec.clientSecret`, et [CVE-2026-153061](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/153xxx/CVE-2026-153061.json) (8,5) permet d'agir comme une autre identité managée montée sur le contrôleur.

Seuls les clusters de management où des utilisateurs qui ne sont pas administrateurs peuvent créer ou modifier des AzureClusterIdentity sont touchés, précise l'[avis GHSA-qwpp-jxj9-mmg2](https://github.com/kubernetes-sigs/cluster-api-provider-azure/security/advisories/GHSA-qwpp-jxj9-mmg2) ; l'[issue 145134](https://github.com/kubernetes/kubernetes/issues/145134) ajoute que le cœur de Kubernetes n'est pas concerné. La mise à jour change des comportements : `spec.certPath` et les identités UserAssignedIdentityCredential sont désactivés par défaut et se réactivent avec `--identity-cert-path-allowed-dirs` et `--identity-credentials-path-allowed-dirs`, et le Secret de `spec.clientSecret` doit être dans le namespace de l'identité. Pour repérer les objets à revoir :

```sh
kubectl get azureclusteridentities -A -o custom-columns='NS:.metadata.namespace,NOM:.metadata.name,TYPE:.spec.type,CERTPATH:.spec.certPath,SECRET_NS:.spec.clientSecret.namespace'
```

L'avis demande aussi d'inspecter chaque `<cluster>-aso-secret` : si `AZURE_CLIENT_CERTIFICATE` contient autre chose qu'un certificat, un JWT commençant par « eyJ » par exemple, l'identifiant est à considérer comme compromis. Il faut alors redémarrer les pods du contrôleur CAPZ pour invalider leur jeton et changer les Secrets qu'il pouvait lire.

## Gitea 28.5.0 : 22 CVE, dont une exécution de commande

Gitea 28.5.0, sortie le 17 décembre d'après sa [note de version](https://github.com/go-gitea/gitea/releases/tag/v28.5.0), a reçu le lendemain 22 enregistrements CVE, tous pour les versions antérieures à 28.5.0. La plus sérieuse, [CVE-2026-72504](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/72xxx/CVE-2026-72504.json), permet à un utilisateur inscrit d'écraser le hook `pre-receive` de son dépôt par un miroir push mal formé et d'exécuter des commandes avec le compte système de Gitea, sur les instances où le serveur LFS et les miroirs push sont actifs ; l'attaque dépend d'une course. L'[avis GHSA-8g5w-8wjf-8gmg](https://github.com/go-gitea/gitea/security/advisories/GHSA-8g5w-8wjf-8gmg) la note 7,5. Les notes les plus hautes du lot viennent de la CISA (CISA-ADP) et visent des dénis de service : 9,4 pour [CVE-2026-154311](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/154xxx/CVE-2026-154311.json), dont l'enregistrement dit pourtant l'impact « limited to availability » (limité à la disponibilité), et 9,1 pour [CVE-2026-152179](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/152xxx/CVE-2026-152179.json), où un petit paquet Debian fait réserver des gigaoctets de mémoire au serveur. L'enregistrement prévient que le processus peut être tué : dans un pod, une limite mémoire évite au moins que la pression retombe sur tout le nœud. La CISA ne relève d'exploitation pour aucune des 22.

## pymilvus 3.0.6, le paquet piégé de mardi

Le 22 décembre, un compte CI détourné a publié une version malveillante de pymilvus sur PyPI et une autre sur TestPyPI, retirées à 08:02 UTC au plus tard. Les [notes de version de 3.0.7](https://github.com/milvus-io/pymilvus/releases/tag/v3.0.7) demandent de vérifier la version installée avec `pip show`, sans importer le module ; le détail et la vérification des images sont dans [notre article de mercredi](/blog/2026-12-23-pymilvus-pypi-compromission).

## Le KEV de la semaine, hors du cluster

![Barres horizontales des 16 ajouts au catalogue KEV du 18 au 23 décembre 2026 par produit : Mitel MiCollab et MiVoice, 8, ajoutés le 18 décembre ; Acronis Backup, 2, le 18 ; Six Apart Movable Type, 2, le 23 ; Quantum CatDV Server, 2, le 23 ; ServiceNow AI Platform, 1, le 22 ; Apple iOS et iPadOS, 1, le 22](images/2026-12-25-actu-cyber-semaine-kev-produits.webp)
*Huit des seize ajouts visent Mitel MiCollab. Graphique Wardpod, données du catalogue KEV de la CISA, version 2026.12.23 du 23 décembre 2026.*

Le [catalogue](https://github.com/cisagov/kev-data) a reçu 16 CVE du 18 au 23 décembre, dernière version publiée à ce matin. Huit concernent Mitel MiCollab, avec une échéance au 21 décembre pour les agences fédérales américaines. Les autres touchent Acronis Backup, ServiceNow AI Platform, Apple iOS et iPadOS, le CMS Movable Type (une injection de commande, CVE-2026-125615) et Quantum CatDV Server. Aucun n'est un composant qu'on déploie d'ordinaire dans Kubernetes ; pour une équipe qui héberge Movable Type dans un conteneur, l'échéance fixée par la CISA aux agences fédérales tombe le 26 décembre.

## À corriger en premier

1. Grafana : 12.4.18, 13.0.16, 13.1.13, 13.2.9, 13.3.4 ou 13.4.1 ; sinon, couper le feature toggle `sqlExpressions` et l'accès anonyme.
2. APISIX Ingress Controller : 2.3.0 après migration des références `$secret://` et `$env://`, ou webhook fermé par NetworkPolicy.
3. CAPZ sur un cluster de management partagé : 1.26.3, 1.27.2 ou 1.28.2, puis contrôle des AzureClusterIdentity et des `<cluster>-aso-secret`.
4. Gitea : 28.5.0.
5. Images Python qui ont pu installer pymilvus le 22 décembre : 3.0.7, avec versions figées et lockfiles régénérés comme le demandent les notes de version.

Wardpod relie chaque CVE à l'image qui la porte et au chemin par lequel le workload est joignable : un Grafana publié par un Ingress et un Grafana accessible seulement depuis le cluster ne reçoivent pas la même priorité.

## Sources

- [CVE-2026-142621, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/142xxx/CVE-2026-142621.json), Grafana Labs (CNA) et CISA-ADP, publié le 22 décembre 2026
- [Releases de Grafana](https://github.com/grafana/grafana/releases), Grafana Labs, GitHub, 22 décembre 2026
- [Grafana v12.4.18](https://github.com/grafana/grafana/releases/tag/v12.4.18), Grafana Labs, GitHub, 22 décembre 2026
- [CVE-2026-130389, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/130xxx/CVE-2026-130389.json), Grafana Labs (CNA), publié le 22 décembre 2026
- [CVE-2026-130388, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/130xxx/CVE-2026-130388.json), Grafana Labs (CNA), publié le 22 décembre 2026
- [CVE-2026-156462, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/156xxx/CVE-2026-156462.json), Apache Software Foundation (CNA) et CISA-ADP, publié le 23 décembre 2026
- [CVE-2026-156463, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/156xxx/CVE-2026-156463.json), Apache Software Foundation (CNA) et CISA-ADP, publié le 23 décembre 2026
- [Releases d'APISIX Ingress Controller, version 2.3.0](https://github.com/apache/apisix-ingress-controller/releases), Apache APISIX, GitHub, 22 décembre 2026
- [CVE-2026-150035, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/150xxx/CVE-2026-150035.json), Kubernetes (CNA) et CISA-ADP, publié le 18 décembre 2026
- [CVE-2026-153059, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/153xxx/CVE-2026-153059.json), Kubernetes (CNA) et CISA-ADP, publié le 18 décembre 2026
- [CVE-2026-153060, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/153xxx/CVE-2026-153060.json), Kubernetes (CNA) et CISA-ADP, publié le 18 décembre 2026
- [CVE-2026-153061, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/153xxx/CVE-2026-153061.json), Kubernetes (CNA) et CISA-ADP, publié le 18 décembre 2026
- [GHSA-qwpp-jxj9-mmg2, AzureClusterIdentity spec.certPath lets a namespace tenant read files from the CAPZ controller pod](https://github.com/kubernetes-sigs/cluster-api-provider-azure/security/advisories/GHSA-qwpp-jxj9-mmg2), Cluster API Provider Azure, 18 décembre 2026
- [Issue 145134, CVE-2026-150035](https://github.com/kubernetes/kubernetes/issues/145134), projet Kubernetes, 19 décembre 2026
- [Gitea v28.5.0](https://github.com/go-gitea/gitea/releases/tag/v28.5.0), Gitea, GitHub, 17 décembre 2026
- [GHSA-8g5w-8wjf-8gmg, Gitea push-mirror LFS hook overwrite leads to RCE](https://github.com/go-gitea/gitea/security/advisories/GHSA-8g5w-8wjf-8gmg), Gitea, 18 décembre 2026
- [CVE-2026-72504, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/72xxx/CVE-2026-72504.json), Gitea (CNA) et CISA-ADP, publié le 18 décembre 2026
- [CVE-2026-154311, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/154xxx/CVE-2026-154311.json), Gitea (CNA) et CISA-ADP, publié le 18 décembre 2026
- [CVE-2026-152179, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/152xxx/CVE-2026-152179.json), Gitea (CNA) et CISA-ADP, publié le 18 décembre 2026
- [PyMilvus v3.0.7](https://github.com/milvus-io/pymilvus/releases/tag/v3.0.7), Milvus, GitHub, 23 décembre 2026
- [Known Exploited Vulnerabilities, dépôt kev-data](https://github.com/cisagov/kev-data), CISA, version 2026.12.23 du 23 décembre 2026

## Crédits des images

- 2026-12-25-actu-cyber-semaine-couverture.webp : schéma Wardpod, d'après les enregistrements CVE ([cvelistV5](https://github.com/CVEProject/cvelistV5)), les releases GitHub de Grafana, d'APISIX Ingress Controller, de Cluster API Provider Azure et de Gitea, le [catalogue KEV de la CISA](https://github.com/cisagov/kev-data) et les [notes de version de PyMilvus 3.0.7](https://github.com/milvus-io/pymilvus/releases/tag/v3.0.7).
- 2026-12-25-actu-cyber-semaine-kev-produits.webp : graphique Wardpod, données du [catalogue KEV de la CISA](https://github.com/cisagov/kev-data), version 2026.12.23 du 23 décembre 2026.
