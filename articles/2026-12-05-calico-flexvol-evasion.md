---
title: "Calico : un pilote FlexVolume donne le nœud à qui peut créer un pod"
description: "CVE-2026-129109 (CVSS 4.0 : 9,4) : le pilote FlexVolume de Calico monte la racine du nœud dans un pod. Corrigé en 3.32.4 et 3.33.1 dès novembre."
image: images/2026-12-05-calico-flexvol-evasion-couverture.webp
---

![Schéma en cinq étapes de l'attaque CVE-2026-129109. En bleu, ce que fait l'attaquant : créer un pod dans un namespace sans le profil Pod Security « restricted », puis lui ajouter un volume flexVolume nodeagent/uds dont l'UID de pod passe par une clé à la casse modifiée. En orange, ce que la faille lui donne : le kubelet lance le pilote en root avec un UID qui contient ../, la racine du nœud est montée en lecture-écriture dans le pod, et sur un nœud du control plane l'attaquant lit les identifiants administrateur et la clé privée de la CA du cluster](images/2026-12-05-calico-flexvol-evasion-couverture.webp)
*La chaîne d'attaque décrite par Tigera. Schéma Wardpod d'après l'enregistrement CVE-2026-129109 publié le 4 décembre 2026.*

Tigera a publié le 4 décembre CVE-2026-129109, une traversée de chemin dans le pilote FlexVolume que l'opérateur de Calico installe sur chaque nœud Linux. Un utilisateur qui a le droit de créer un pod peut s'en servir pour monter la racine du nœud dans son conteneur, en lecture-écriture, et devenir root sur la machine. Les versions corrigées de Calico sont sorties les 10 et 12 novembre, sans que leurs notes de version parlent de sécurité : si vous avez mis à jour depuis, vous êtes déjà protégé.

## Ce que fait la faille

L'[enregistrement CVE publié par Tigera](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/129xxx/CVE-2026-129109.json) décrit le mécanisme. Quand Calico est installé par l'opérateur Tigera, un pilote FlexVolume (`nodeagent~uds/uds`) est posé par défaut sur chaque nœud Linux, et le kubelet l'exécute en root sur l'hôte dès qu'un pod monte un volume qui l'utilise. Le pilote lisait l'UID du pod, son nom, son namespace et son compte de service dans les options du montage, puis se servait de l'UID pour construire des chemins sur le système de fichiers de l'hôte, sans le valider.

Kubernetes réserve ces clés d'options au kubelet. Mais le pilote comparait les clés sans tenir compte de la casse : une clé écrite autrement, que l'API server ne reconnaît pas comme réservée, suffisait à lui faire passer un UID choisi par le créateur du pod. Avec des `../` dans cet UID, le pilote monte dans le pod le répertoire de l'hôte que l'on veut, y compris la racine du nœud. Si le pod tourne sur un nœud du control plane, la fiche ajoute que l'attaquant lit les identifiants de l'administrateur du cluster et la clé privée de la CA.

Le correctif, fusionné le 5 novembre dans la [PR calico 14506](https://github.com/projectcalico/calico/pull/14506) (« Improve flexvolume driver option validation »), change la source de l'UID. Dans le [code du pilote en 3.32.4](https://github.com/projectcalico/calico/blob/v3.32.4/pod2daemon/flexvol/flexvoldriver.go), il est tiré du chemin du répertoire de volume fourni par le kubelet, doit avoir la forme d'un UUID ou d'un hachage de 32 caractères hexadécimaux, et la valeur des options doit lui être identique.

## Ce qui est touché, et ce qui ne l'est pas

D'après la fiche, le composant en cause est `pod2daemon-flexvol`. Sont touchées :

- Calico open source avant 3.32.4, et 3.33.0 ;
- Calico Enterprise avant 3.22.9, et de 3.23.0 à 3.23.3 ;
- Calico Cloud avant 24.1.2.

Les [notes de version de la 3.32.4](https://github.com/projectcalico/calico/blob/v3.32.4/release-notes/v3.32.4-release-notes.md) sont datées du 10 novembre, celles de la 3.33.1 du 12 novembre. Dans le chart `tigera-operator` de Calico, la 3.32.4 embarque l'opérateur v1.42.8 et la 3.33.1 l'opérateur v1.44.1.

La fiche vise les installations gérées par l'opérateur. Le manifeste `calico.yaml` de la v3.32.4, l'autre méthode d'installation, ne référence pas l'image `pod2daemon-flexvol`. La fiche ne parle que des nœuds Linux.

![Frise du 28 octobre au 8 décembre 2026 : le 5 novembre, correctif fusionné par la PR calico 14506 ; le 10 novembre, Calico 3.32.4 ; le 12 novembre, Calico 3.33.1 ; le 4 décembre, publication de CVE-2026-129109, notée 9,4 en CVSS 4.0. Une flèche marque les 24 jours entre la 3.32.4 et la CVE](images/2026-12-05-calico-flexvol-evasion-frise.webp)
*Les versions corrigées ont précédé la CVE de plus de trois semaines. Graphique Wardpod, données des notes de version Calico, de la PR calico 14506 et de l'enregistrement CVE-2026-129109, lus le 5 décembre 2026.*

Pendant ces trois semaines, un scanner qui raisonne par CVE n'avait rien à signaler sur l'image `pod2daemon-flexvol`. Les notes de la 3.32.4 ne mentionnent le pilote que pour une option d'installation.

## Faut-il corriger tout de suite ?

La note CVSS 4.0 attribuée par Tigera est de 9,4, avec un vecteur réseau et des privilèges faibles (`PR:L`). Ce « privilège faible » est le droit de créer un pod, et il ne suffit pas toujours. Le 5 décembre, la faille n'est pas dans le [catalogue KEV de la CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (version 2026.12.04) et l'[API EPSS de FIRST](https://api.first.org/data/v1/epss?cve=CVE-2026-129109) ne lui donne pas encore de score. Ni Tigera ni la CISA ne signalent d'exploitation.

Le vrai filtre est le profil Pod Security. La fiche limite l'attaque aux namespaces qui n'appliquent pas le profil « restricted ». Les [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) expliquent pourquoi : le profil restricted n'autorise que les volumes `configMap`, `csi`, `downwardAPI`, `emptyDir`, `ephemeral`, `persistentVolumeClaim`, `projected` et `secret`, donc pas `flexVolume`. Le profil baseline, lui, n'interdit que `hostPath` et laisse passer ce volume.

Le risque se concentre donc sur les clusters où quelqu'un qui n'est pas administrateur peut créer des pods dans un namespace en baseline ou sans profil : runners de CI qui lancent un pod par job, équipes de développement avec un namespace chacune, contrôleurs de workflows, ou une application compromise dont le compte de service a le droit `create` sur les pods. Sur un cluster où seuls les administrateurs déploient, la faille ne leur donne rien qu'ils n'aient déjà. Corrigez quand même : la version est disponible depuis novembre.

## Dans le cluster

Commencez par la version de Calico et l'image du pilote. L'opérateur l'installe par un init container `flexvol-driver` dans le DaemonSet de `calico-node` :

```sh
kubectl get clusterinformation default -o jsonpath='{.spec.calicoVersion}{"\n"}'
kubectl get installation default -o jsonpath='{.status.calicoVersion}{"\n"}'
kubectl get ds -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\t"}{.spec.template.spec.initContainers[*].image}{"\n"}{end}' | grep flexvol
```

Si vous êtes avant 3.32.4, ou en 3.33.0, passez l'opérateur à la 3.32.4 ou à la 3.33.1 par le chart `tigera-operator` ou le manifeste de l'opérateur, selon votre méthode d'installation, puis relancez la dernière commande pour voir le nouveau tag sur tous les nœuds.

Ne comptez pas sur `flexVolumePath: None` dans la ressource `Installation` pour désactiver le pilote en attendant. La [description du champ dans les CRD de l'opérateur](https://github.com/projectcalico/calico/blob/v3.32.4/manifests/operator-crds.yaml) précise qu'avec `None` le pilote n'est pas installé, mais qu'un pilote déjà présent dans le chemin par défaut est mis à jour. Il reste donc sur le nœud.

Cherchez ensuite les pods qui montent un volume `flexVolume`, quel que soit le pilote. Un pod applicatif n'a en général aucune raison d'en avoir un :

```sh
kubectl get pods -A -o json | jq -r '.items[] | select(any(.spec.volumes[]?; .flexVolume)) | "\(.metadata.namespace)/\(.metadata.name)\t\([.spec.volumes[] | .flexVolume.driver // empty] | join(","))"'
```

Repérez enfin les namespaces qui n'appliquent pas le profil restricted, et vérifiez qui peut y créer des pods :

```sh
kubectl get ns -L pod-security.kubernetes.io/enforce
kubectl auth can-i create pods -n <namespace> --as=system:serviceaccount:<namespace>:<compte>
```

Pour durcir un namespace, testez d'abord le passage en restricted à blanc. La [documentation Kubernetes](https://kubernetes.io/docs/tasks/configure-pod-container/enforce-standards-namespace-labels/) indique qu'en mode dry run les contrôles s'exécutent et renvoient en avertissement les pods existants qui ne passeraient pas, sans modifier le namespace :

```sh
kubectl label --dry-run=server --overwrite ns <namespace> pod-security.kubernetes.io/enforce=restricted
```

## Deux autres avis Calico le même jour

Tigera a publié deux autres CVE le 4 décembre, toutes deux corrigées dans des versions plus anciennes. [CVE-2026-16789](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/16xxx/CVE-2026-16789.json) (CVSS 4.0 : 7,0) touche le plugin CNI avec le datastore Kubernetes et l'IPAM de Calico : en jouant sur les annotations `cni.projectcalico.org/podIP` et `cni.projectcalico.org/ipAddrs`, le créateur d'un pod pouvait faire libérer l'adresse IP d'un workload d'un autre namespace et la récupérer. Le vecteur CVSS de la fiche classe ces privilèges comme élevés (`PR:H`). Calico open source est corrigé en 3.32.3.

[CVE-2026-41188](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/41xxx/CVE-2026-41188.json) (CVSS 4.0 : 6,0) concerne Dikastes, le serveur de politiques applicatives, qui écrit dans ses journaux les en-têtes `Authorization` et `Cookie` des requêtes quand il tourne avec `--debug`. La fiche précise que Dikastes n'est pas déployé par défaut et ne journalise pas à ce niveau par défaut. Calico open source est corrigé en 3.31.6.

Wardpod retrouve dans les SBOM de vos clusters la version de `pod2daemon-flexvol` et des autres images Calico., sur tous les clusters à la fois, ce qui dit en une recherche lesquels sont encore avant 3.32.4.

## Sources

- [CVE-2026-129109, Calico FlexVolume driver pod UID path traversal allows container escape to the host](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/129xxx/CVE-2026-129109.json), Tigera (CNA), publié le 4 décembre 2026
- [CVE-2026-16789, Calico CNI pod annotations allow releasing and taking over other workloads' IP addresses](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/16xxx/CVE-2026-16789.json), Tigera (CNA), publié le 4 décembre 2026
- [CVE-2026-41188, Calico app-policy discloses sensitive HTTP request data](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/41xxx/CVE-2026-41188.json), Tigera (CNA), publié le 4 décembre 2026
- [Improve flexvolume driver option validation, PR 14506](https://github.com/projectcalico/calico/pull/14506), projectcalico/calico, fusionnée le 5 novembre 2026
- [Notes de version de Calico v3.32.4](https://github.com/projectcalico/calico/blob/v3.32.4/release-notes/v3.32.4-release-notes.md), projectcalico/calico, 10 novembre 2026
- [Release v3.32.4](https://github.com/projectcalico/calico/releases/tag/v3.32.4), projectcalico/calico
- [flexvoldriver.go en v3.32.4](https://github.com/projectcalico/calico/blob/v3.32.4/pod2daemon/flexvol/flexvoldriver.go), projectcalico/calico
- [CRD de l'opérateur, champ flexVolumePath](https://github.com/projectcalico/calico/blob/v3.32.4/manifests/operator-crds.yaml), projectcalico/calico, v3.32.4
- [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), CISA, version 2026.12.04
- [API EPSS, CVE-2026-129109](https://api.first.org/data/v1/epss?cve=CVE-2026-129109), FIRST, lue le 5 décembre 2026
- [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/), Kubernetes
- [Enforce Pod Security Standards with Namespace Labels](https://kubernetes.io/docs/tasks/configure-pod-container/enforce-standards-namespace-labels/), Kubernetes

## Crédits des images

- 2026-12-05-calico-flexvol-evasion-couverture.webp : schéma Wardpod, d'après l'enregistrement CVE-2026-129109 publié par Tigera le 4 décembre 2026.
- 2026-12-05-calico-flexvol-evasion-frise.webp : graphique Wardpod, données des notes de version Calico, de la PR calico 14506 et de l'enregistrement CVE-2026-129109, lus le 5 décembre 2026.
