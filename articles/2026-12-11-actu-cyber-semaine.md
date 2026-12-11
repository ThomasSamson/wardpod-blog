---
title: "L'actu cyber de la semaine du 4 au 11 décembre 2026"
description: "Une faille du noyau Linux et TeamCity exploitées selon la CISA, deux CVE Kubernetes corrigées en 1.37.4, 1.36.8 et 1.35.12 : les mises à jour de la semaine."
image: images/2026-12-11-actu-cyber-semaine-couverture.webp
---

![Tableau des sept failles de la semaine du 4 au 11 décembre 2026 avec leur composant, leur CVE, leur statut et les versions corrigées. Exploitées, en orange : noyau Linux CVE-2026-52910, ajoutée au KEV le 9 décembre, et TeamCity On-Premises CVE-2026-136858, ajoutée le 10 décembre. Corrigées, en bleu : kube-apiserver CVE-2026-124275 et kube-controller-manager CVE-2026-126533 en 1.37.4, 1.36.8 et 1.35.12, OpenBao CVE-2026-104088 en 2.6.2, Kargo CVE-2026-77624 en 1.9.10, 1.10.9 et 1.11.12, pilote MongoDB Node.js CVE-2026-126837 en 7.8.0](images/2026-12-11-actu-cyber-semaine-couverture.webp)
*Les sept failles retenues cette semaine. Schéma Wardpod, d'après le catalogue KEV de la CISA (version 2026.12.10), les enregistrements CVE et la GitHub Advisory Database.*

Deux composants qu'on croise dans presque toutes les équipes sont entrés au catalogue KEV de la CISA cette semaine : le noyau Linux, pour une élévation de privilèges locale, et le serveur CI TeamCity, dont les agents de build peuvent être usurpés sans compte. Le projet Kubernetes a de son côté corrigé le 8 décembre deux failles du plan de contrôle, trouvées par OpenAI, qui donnent à un utilisateur authentifié l'exécution de code dans kube-apiserver ou le jeton d'un compte de service capable de lire tous les Secrets.

## Noyau Linux : CVE-2026-52910, exploitée

La CISA a ajouté CVE-2026-52910 au [catalogue KEV](https://github.com/cisagov/kev-data) le 9 décembre, avec une échéance au 12 décembre et une demande d'examen forensique. La fiche ne dit rien des attaques observées. L'[enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/52xxx/CVE-2026-52910.json) décrit une utilisation après libération dans le mécanisme reuseport : un programme cBPF attaché à un groupe de sockets UDP `SO_REUSEPORT` est libéré sans attendre la fin de la période de grâce RCU, alors que la réception d'un paquet peut encore le lire. La note de 7,8 en CVSS 3.1, publiée avec l'enregistrement du CNA Linux, part d'un utilisateur local sans privilège : d'après son explication, le chemin ne demande ni `CAP_NET_ADMIN` ni espace de noms utilisateur. Red Hat, dans le même enregistrement, retient 6,4 avec des privilèges élevés et une complexité haute. Les deux évaluations divergent donc sur ce qu'il faut pour atteindre la faille.

Dans un cluster, tous les conteneurs d'un nœud partagent son noyau : le processus local peut être celui d'un pod. Le code fautif date de la 4.5. Les branches stables corrigées commencent à 5.10.259, 5.15.210, 6.1.176, 6.6.143, 6.12.94, 6.18.36 et 7.0.13, et la 7.1 contient le correctif. Les distributions rétroportent sous leurs propres numéros : comparez avec l'avis de la vôtre. Pour lister les noyaux de vos nœuds :

```sh
kubectl get nodes -o custom-columns=NOM:.metadata.name,NOYAU:.status.nodeInfo.kernelVersion,OS:.status.nodeInfo.osImage
```

## TeamCity : n'importe qui peut prendre la place d'un agent de build

CVE-2026-136858, publiée le 2 décembre par JetBrains, est entrée au [KEV](https://github.com/cisagov/kev-data) le 10 décembre, échéance au 13 décembre, examen forensique demandé. L'[enregistrement CVE de JetBrains](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/136xxx/CVE-2026-136858.json) parle d'un contournement d'authentification pendant l'enregistrement des agents, qui permet de prendre la place d'un agent autorisé ; note de 9,1 en CVSS 3.1, sans privilège ni interaction. La fiche de la CISA précise les conséquences : un attaquant peut intercepter les builds, accéder à leurs secrets et modifier leurs résultats et artefacts. Les versions corrigées sont 2026.1.7, 2026.2.3 et 2026.3.

Si votre serveur TeamCity tourne dans le cluster, le jeton de registre, les clés de déploiement et les kubeconfig injectés dans les builds sont à considérer comme exposés tant que la mise à jour n'est pas faite. Après la mise à jour, faites tourner ces secrets si le serveur était joignable depuis internet.

## Kubernetes : deux failles du plan de contrôle trouvées par OpenAI

Le Security Response Committee a publié le 8 décembre deux avis, corrigés dans kube-apiserver et kube-controller-manager 1.37.4, 1.36.8 et 1.35.12, ainsi que dans `k8s.io/client-go` 0.37.4, 0.36.8 et 0.35.12. Les deux enregistrements CVE nomment OpenAI comme découvreur et Chris Ayoub comme rapporteur. Aucun n'est au KEV.

[CVE-2026-124275](https://github.com/kubernetes/kubernetes/issues/144789) (CVSS 3.1 de 8,0) est une concurrence d'accès dans l'évaluateur JSONPath de client-go. Elle n'est atteinte que par une CustomResourceDefinition dont une colonne `additionalPrinterColumns[].jsonPath` utilise le mot-clé `range` : des lectures simultanées de ses ressources au format Table peuvent alors mener à l'exécution de code dans kube-apiserver, selon le binaire et l'architecture, et, quel que soit le binaire, à un plantage. Il faut le droit de créer ou modifier une CRD. Avant de mettre à jour, l'avis propose de lister les CRD concernées, puis de poser une ValidatingAdmissionPolicy qui refuse les `jsonPath` contenant `range` (lancez d'abord la commande, une CRD existante qui correspond ne pourrait plus être modifiée) :

```sh
kubectl get crd -o json | jq -r '.items[] | select(any(.spec.versions[].additionalPrinterColumns[]?; .jsonPath | test("range"))) | .metadata.name'
```

[CVE-2026-126533](https://github.com/kubernetes/kubernetes/issues/144790) (8,8) demande moins : créer un objet et contrôler un Service, un Pod ou un Node. Un `ownerReference` au nom forgé détourne la requête du garbage collector vers la sous-ressource `proxy` d'un pod, d'un service ou d'un nœud, ce qui livre son jeton de compte de service. Ce compte peut lire, modifier et supprimer toute ressource du cluster, Secrets compris. L'avis signale que les clusters créés avec kubeadm sont couramment touchés, car kube-controller-manager y tourne avec `--use-service-account-credentials=true`. Pour vérifier sur un cluster kubeadm :

```sh
kubectl -n kube-system get pods -l component=kube-controller-manager -o yaml | grep use-service-account-credentials
```

En attendant la mise à jour, l'avis fournit deux ValidatingAdmissionPolicy : l'une refuse les noms de propriétaire contenant `/` ou `%`, à passer en Audit puis en Deny, l'autre interdit au garbage collector les requêtes vers `pods/proxy`, `services/proxy` et `nodes/proxy`. Dans les journaux d'audit, une requête `proxy` émise par `system:serviceaccount:kube-system:generic-garbage-collector` est anormale. Sur un service managé, la date dépend de votre fournisseur : surveillez l'arrivée des versions de patch citées plus haut.

## Istio et Calico, traités cette semaine

Le bulletin Istio du 2 décembre, dont un plantage d'istiod sans identifiants par le port 15010, est détaillé dans [l'article de mercredi](/blog/2026-12-09-istio-istiod-bulletin-decembre), avec les versions 1.32.1, 1.31.5 et 1.30.9. Le pilote FlexVolume de Calico qui monte la racine du nœud dans un pod fait l'objet de [l'article du 5 décembre](/blog/2026-12-05-calico-flexvol-evasion).

## OpenBao, Kargo, MongoDB : trois avis critiques de la base GitHub

Ces trois avis sont entrés cette semaine dans la GitHub Advisory Database, classés critiques, et les scanners qui s'appuient sur cette base peuvent désormais les signaler.

OpenBao, gestionnaire de secrets open source, a reçu [GHSA-rh46-vc3j-w2w3](https://github.com/advisories/GHSA-rh46-vc3j-w2w3) (CVE-2026-104088, CVSS 4.0 de 9,2) le 7 décembre. D'après l'[enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/104xxx/CVE-2026-104088.json), certaines opérations internes passées par l'authentification en ligne ou les workflows étaient traitées comme des connexions et émettaient un jeton, auquel la résolution d'identité pouvait attacher des politiques. Les plugins maintenus par la communauté ne résolvent pas de politique sur ces opérations, ce qui limite la portée du jeton par défaut. Correction en 2.6.2 ; l'avis ne donne pas de version corrigée pour le module `github.com/openbao/openbao` (1.1.5 et antérieures).

Kargo, l'outil de promotion d'Akuity, a reçu [GHSA-xx8h-gw9m-m95p](https://github.com/advisories/GHSA-xx8h-gw9m-m95p) (CVE-2026-77624, 9,3) le 11 décembre. Les points d'API génériques derrière `kargo create -f` et `kargo apply -f` écrivent les Role, RoleBinding et ServiceAccount avec les droits du serveur Kargo, et non ceux du demandeur, selon l'[enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/77xxx/CVE-2026-77624.json). Il faut un rôle personnalisé qui délègue la gestion du RBAC d'un projet : les rôles non administrateurs par défaut ne sont pas touchés. Versions corrigées : 1.9.10, 1.10.9, 1.11.12 et 1.12.0.

Le paquet npm `mongodb`, de 3.3.3 à 7.8.0 exclu, a reçu [GHSA-qmhq-mh7j-xr7c](https://github.com/advisories/GHSA-qmhq-mh7j-xr7c) (CVE-2026-126837, 9,1) le 8 décembre. Avec une chaîne `mongodb+srv://`, une réponse DNS SRV forgée peut rediriger la connexion vers un hôte choisi par l'attaquant, et TLS n'y change rien puisque le certificat est vérifié contre l'hôte redirigé, d'après l'[enregistrement de MongoDB](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/126xxx/CVE-2026-126837.json). Il faut pouvoir falsifier les réponses DNS reçues par l'application. Seule la 7.8.0, publiée le 30 octobre, corrige : la branche 6.x, dont la dernière version est 6.22.0 sur le [registre npm](https://registry.npmjs.org/mongodb), reste dans la plage touchée. Le contournement est une chaîne `mongodb://` avec une liste d'hôtes explicite. `npm ls mongodb` dans chaque dépôt dit où vous en êtes.

Pour trouver TeamCity, OpenBao et Kargo dans vos clusters :

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.spec.containers[*].image}{"\n"}{end}' | grep -iE 'teamcity|openbao|kargo'
```

## Les autres ajouts au KEV

Du 4 au 10 décembre, la CISA a ajouté quatorze vulnérabilités au catalogue (version 2026.12.10). Quatre sont chez Microsoft : CVE-2026-142748 dans le pipeline de compilation dynamique d'ASP.NET pour .NET Framework, la seule de la semaine marquée comme utilisée par des rançongiciels ; CVE-2026-105519 dans IIS, corrigée hors calendrier ; CVE-2026-145693 dans Outlook on the web d'Exchange ; CVE-2026-139934 dans Azure API Management Classic, pour laquelle la CISA demande aussi de faire tourner les identifiants et secrets concernés. Le reste vise des équipements et des logiciels d'entreprise : F5 BIG-IP APM et AI Guardrails, Fortinet FortiAnalyzer et FortiManager, PAN-OS, Cisco Secure Email Gateway, PingIDM (deux CVE) et WhatsApp.

![Barres horizontales des quatorze ajouts au catalogue KEV du 4 au 10 décembre 2026 par éditeur : Microsoft 4 (.NET Framework, IIS, Exchange, Azure APIM), Ping Identity 2 (PingIDM), F5 2 (BIG-IP APM, AI Guardrails), et une entrée chacun pour Palo Alto Networks (PAN-OS), Meta (WhatsApp), Linux (noyau), JetBrains (TeamCity), Fortinet (FortiAnalyzer, FortiManager) et Cisco (Secure Email Gateway). Les barres Linux et JetBrains sont en orange](images/2026-12-11-actu-cyber-semaine-kev-editeurs.webp)
*Deux des quatorze ajouts concernent un cluster ou sa chaîne CI. Graphique Wardpod, données du catalogue KEV de la CISA, version 2026.12.10 du 10 décembre 2026.*

## À corriger en premier

1. Noyau des nœuds : version corrigée de votre distribution pour CVE-2026-52910, puis redémarrage nœud par nœud.
2. TeamCity : 2026.1.7, 2026.2.3 ou 2026.3, puis rotation des secrets utilisés par les builds.
3. kube-controller-manager et kube-apiserver : 1.37.4, 1.36.8 ou 1.35.12 ; d'ici là, les deux politiques d'admission de l'avis CVE-2026-126533.
4. OpenBao : 2.6.2.
5. Kargo, si des rôles personnalisés délèguent la gestion du RBAC : 1.9.10, 1.10.9, 1.11.12 ou 1.12.0.
6. Applications Node.js en `mongodb+srv://` : `mongodb` 7.8.0, ou chaîne `mongodb://` explicite.

Wardpod place ces CVE de P1 à P4 selon le KEV, l'EPSS du jour et l'exposition de chaque workload ; sa recherche par nom ou par purl dans les SBOM indique sur quels clusters tournent TeamCity, OpenBao, Kargo ou le paquet `mongodb`, et en quelle version.

## Sources

- [Known Exploited Vulnerabilities, dépôt kev-data](https://github.com/cisagov/kev-data), CISA, version 2026.12.10 du 10 décembre 2026
- [CVE-2026-52910, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/52xxx/CVE-2026-52910.json), Linux (CNA), Red Hat et CISA-ADP, mis à jour le 10 décembre 2026
- [CVE-2026-136858, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/136xxx/CVE-2026-136858.json), JetBrains (CNA) et CISA-ADP, publié le 2 décembre 2026
- [CVE-2026-124275: kube-apiserver remote code execution via data race](https://github.com/kubernetes/kubernetes/issues/144789), Kubernetes Security Response Committee, 8 décembre 2026
- [CVE-2026-126533: crafted owner references can disclose the garbage collector's service account token](https://github.com/kubernetes/kubernetes/issues/144790), Kubernetes Security Response Committee, 8 décembre 2026
- [CVE-2026-124275, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/124xxx/CVE-2026-124275.json), Kubernetes (CNA), publié le 9 décembre 2026
- [CVE-2026-126533, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/126xxx/CVE-2026-126533.json), Kubernetes (CNA), publié le 9 décembre 2026
- [GHSA-rh46-vc3j-w2w3, OpenBao - Internal Operation Dispatching Leads to Token Creation](https://github.com/advisories/GHSA-rh46-vc3j-w2w3), GitHub Advisory Database, 7 décembre 2026
- [CVE-2026-104088, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/104xxx/CVE-2026-104088.json), GitHub (CNA), 7 décembre 2026
- [GHSA-xx8h-gw9m-m95p, Kargo: Privilege escalation via Generic Resource Creation API Endpoints](https://github.com/advisories/GHSA-xx8h-gw9m-m95p), GitHub Advisory Database, 11 décembre 2026
- [CVE-2026-77624, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/77xxx/CVE-2026-77624.json), GitHub (CNA), 9 décembre 2026
- [GHSA-qmhq-mh7j-xr7c, MongoDB Node.js driver SRV validation can redirect database traffic outside the expected domain](https://github.com/advisories/GHSA-qmhq-mh7j-xr7c), GitHub Advisory Database, 8 décembre 2026
- [CVE-2026-126837, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/126xxx/CVE-2026-126837.json), MongoDB (CNA), publié le 12 novembre 2026
- [Métadonnées du paquet mongodb](https://registry.npmjs.org/mongodb), registre npm
- [Une requête sans identifiants suffit à arrêter istiod](/blog/2026-12-09-istio-istiod-bulletin-decembre), Wardpod, 9 décembre 2026
- [Calico : un pilote FlexVolume donne le nœud à qui peut créer un pod](/blog/2026-12-05-calico-flexvol-evasion), Wardpod, 5 décembre 2026

## Crédits des images

- 2026-12-11-actu-cyber-semaine-couverture.webp : schéma Wardpod, d'après le catalogue KEV de la CISA (version 2026.12.10), les enregistrements CVE et la GitHub Advisory Database.
- 2026-12-11-actu-cyber-semaine-kev-editeurs.webp : graphique Wardpod, données du catalogue KEV de la CISA (version 2026.12.10 du 10 décembre 2026).
