---
title: "L'actu cyber de la semaine du 11 au 18 décembre 2026"
description: "Drupal SA-CORE-2026-020 au KEV le lendemain de son correctif ; Next.js, Argo CD, Grafana, Tomcat et httpd y entrent avec des CVE de 2023 à 2025."
image: "images/2026-12-18-actu-cyber-semaine-couverture.webp"
---

![Graphique en haltères de sept failles ajoutées au catalogue KEV entre le 11 et le 17 décembre 2026. Pour chacune, un point bleu marque la publication de la CVE et un point orange l'ajout au KEV : Apache Tomcat CVE-2023-45648, 3,2 ans d'écart ; Argo CD CVE-2024-37152 et Apache httpd CVE-2024-38474, 2,5 ans ; Next.js CVE-2025-29927, 1,7 an ; Grafana CVE-2025-4123, 1,6 an ; Vite CVE-2026-140097, 11 jours ; Drupal core CVE-2026-154269, le même jour](images/2026-12-18-actu-cyber-semaine-couverture.webp)
*Cinq des sept failles de composants courants ajoutées au KEV cette semaine ont plus d'un an. Graphique Wardpod, données du catalogue KEV de la CISA (version 2026.12.17) et des enregistrements CVE.*

La CISA a ajouté 28 vulnérabilités à son catalogue KEV du 11 au 17 décembre, dont 22 le seul 16 décembre. Parmi elles, une faille de Drupal publiée la veille de son ajout, et cinq failles anciennes de composants qu'on trouve dans beaucoup de clusters : Next.js, Argo CD, Grafana, Apache httpd et Tomcat. Une image construite il y a deux ans sur une de ces versions embarque désormais une faille que la CISA dit exploitée.

## Drupal : SA-CORE-2026-020 exploitée dès le lendemain

Drupal a publié le 16 décembre l'avis SA-CORE-2026-020, classé « Critical ». La CISA l'a ajouté au [catalogue KEV](https://github.com/cisagov/kev-data) le 17 sous le numéro CVE-2026-154269, avec une échéance au 20 décembre. Sa fiche décrit un défaut d'autorisation dans le module JSON:API : un attaquant sans compte peut lire des données et des valeurs dont l'accès devrait être restreint. L'[enregistrement CVE publié par Drupal](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/154xxx/CVE-2026-154269.json) donne les versions corrigées : 10.6.24, 11.4.15, 11.5.1 et 12.0.1. La CISA y ajoute une note CVSS 3.1 de 5,3, une fuite d'information sans effet sur l'intégrité.

C'est le troisième avis du cœur de Drupal à entrer au KEV depuis le 24 novembre, après celui de l'installeur traité [le 25 novembre](/blog/2026-11-25-drupal-install-php-kev) et SA-CORE-2026-019, suivi dans [le condensé du 4 décembre](/blog/2026-12-04-actu-cyber-semaine). Une image passée en 11.4.14 pour ce dernier est de nouveau en retard. Reconstruisez-la en 11.4.15 et lancez `drush updatedb`.

## Next.js : le contournement du middleware entre au KEV

CVE-2025-29927 date de mars 2025. Une application Next.js qui fait son contrôle d'autorisation dans le middleware peut voir ce contrôle contourné, d'après l'[avis GHSA-f82v-jwr5-mffw](https://github.com/advisories/GHSA-f82v-jwr5-mffw) (CVSS 3.1 de 9,1 chez GitHub). Les versions corrigées sont 12.3.5, 13.5.9, 14.2.25 et 15.2.3. La CISA l'a ajoutée au [KEV](https://github.com/cisagov/kev-data) le 16 décembre, échéance au 19 décembre, en demandant un examen forensique. Dans l'[enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2025/29xxx/CVE-2025-29927.json), l'évaluation SSVC de la CISA indiquait déjà une exploitation active le 25 mars 2025.

L'avis précise que les déploiements hébergés chez Vercel sont protégés automatiquement ; un Next.js auto-hébergé dans un cluster dépend de sa seule version. Si la mise à jour attend, l'avis recommande d'empêcher les requêtes externes qui portent l'en-tête `x-middleware-subrequest` d'atteindre l'application : c'est au contrôleur Ingress ou au proxy de tête de le retirer. Dans chaque dépôt, `npm ls next` donne la version embarquée.

## Argo CD et Grafana, deux outils du cluster lui-même

[CVE-2024-37152](https://github.com/CVEProject/cvelistV5/blob/main/cves/2024/37xxx/CVE-2024-37152.json) laisse lire sans authentification le point d'API `/api/v1/settings` d'Argo CD. L'enregistrement précise que les réglages sensibles y sont masqués, sauf `passwordPattern`, et la note de GitHub est de 5,3. Les plages touchées commencent à 2.9.3, 2.10.0 et 2.11.0 et s'arrêtent aux corrections 2.9.17, 2.10.12 et 2.11.3. Une installation en 3.x est hors des plages décrites.

[CVE-2025-4123](https://github.com/CVEProject/cvelistV5/blob/main/cves/2025/4xxx/CVE-2025-4123.json) combine dans Grafana une traversée de chemin côté client et une redirection ouverte : un lien piégé charge un plugin frontal hébergé par l'attaquant, qui exécute du JavaScript dans le navigateur de la victime. Il n'est pas nécessaire d'avoir les droits d'éditeur, et l'attaque marche sans compte si l'accès anonyme est activé. Avec le plugin Image Renderer installé, la redirection donne en plus une SSRF en lecture. Grafana Labs note la faille 7,6 et signale que sa politique CSP par défaut bloque le XSS. Versions corrigées : 10.4.19, 11.2.10, 11.3.7, 11.4.5, 11.5.5, 11.6.2 et 12.0.1. Les deux failles sont au [KEV](https://github.com/cisagov/kev-data) depuis le 16 décembre, échéances au 19 pour Argo CD et au 30 pour Grafana.

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.spec.containers[*].image}{"\n"}{end}' | grep -iE 'argocd|grafana|tomcat|httpd|drupal'
```

## Apache httpd et Tomcat : deux failles HTTP anciennes

Le même jour, la CISA a ajouté [CVE-2024-38474](https://github.com/CVEProject/cvelistV5/blob/main/cves/2024/38xxx/CVE-2024-38474.json), une faille de `mod_rewrite` dans httpd 2.4.59 et antérieures, corrigée en 2.4.60. Selon les règles de réécriture en place, un attaquant peut exécuter des scripts de répertoires que la configuration autorise sans qu'aucune URL n'y mène, ou lire le source de scripts CGI. La CISA la note 8,1 et demande un examen forensique. Le projet prévient que certaines `RewriteRule` qui capturent et substituent de façon risquée échouent depuis 2.4.60 sans le drapeau `UnsafeAllow3F`. Une image à jour en 2.4.72, la version présentée [mercredi](/blog/2026-12-16-apache-httpd-2472-http2), est couverte.

[CVE-2023-45648](https://github.com/CVEProject/cvelistV5/blob/main/cves/2023/45xxx/CVE-2023-45648.json) touche Tomcat : un en-tête trailer invalide peut faire traiter une requête comme plusieurs, ce qui ouvre la voie au request smuggling derrière un proxy inverse. Un contrôleur Ingress devant un pod Tomcat est exactement cette configuration. L'enregistrement liste comme touchées les versions jusqu'à 11.0.0-M11, 10.1.13, 9.0.81 et 8.5.93, et recommande 11.0.0-M12, 10.1.14, 9.0.81 ou 8.5.94. Il cite donc 9.0.81 à la fois parmi les versions touchées et comme correction : sur la branche 9, visez une version postérieure à 9.0.81.

## Vite : l'avis entre dans la base GitHub

La faille du serveur de développement de Vite, au KEV depuis le 11 décembre, est détaillée dans [notre article du 12 décembre](/blog/2026-12-12-vite-serveur-dev-kev). Ce qui change : GitHub a validé l'[avis GHSA-p4f5-76q4-ffq7](https://github.com/advisories/GHSA-p4f5-76q4-ffq7) dans sa base le 16 décembre, et les scanners qui s'appuient sur elle peuvent désormais le signaler.

## Kubeflow Model Registry : n'importe quel pod du maillage lit les modèles des autres

L'[avis GHSA-r7g8-78wq-m666](https://github.com/advisories/GHSA-r7g8-78wq-m666), publié le 11 décembre (CVE-2026-63631, CVSS 3.1 de 9,9), décrit une AuthorizationPolicy Istio livrée avec Model Registry : elle laisse passer toute requête qui porte un en-tête `Authorization` non vide sans en-tête `kubeflow-userid`, sans contrôler l'identité ni l'espace de noms de l'appelant. Aucune RequestAuthentication ne valide le jeton, et le serveur ne fait aucun contrôle de son côté. Un pod d'un autre tenant peut donc présenter son propre jeton de compte de service pour lire, modifier ou supprimer les modèles et leurs artefacts, y compris l'URI d'un ModelArtifact utilisée par les runtimes de serving. La correction est dans la 0.3.11. L'évaluation SSVC de la CISA, dans l'[enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/63xxx/CVE-2026-63631.json), ne relève pas d'exploitation.

## Client JavaScript de Kubernetes : la politique d'exécution contournée

Le projet Kubernetes a publié le 16 décembre [CVE-2026-153332](https://github.com/kubernetes/kubernetes/issues/145015) (6,7). Dans `@kubernetes/client-node` 2.0.2, les anciens fournisseurs d'authentification `gcp` et `azure` exécutent `cmd-path` sans consulter la politique `ExecCredentialPluginPolicy`, même réglée sur `DenyAll` ou `Allowlist`. Seule une application qui active cette politique et charge des kubeconfig fournis par des utilisateurs est touchée ; les clusters ne le sont pas. La 2.0.3 corrige en supprimant ces deux fournisseurs : un code qui s'en sert doit passer aux plugins `exec`, `gke-gcloud-auth-plugin` ou `kubelogin`.

## Les autres ajouts au KEV

![Barres horizontales des 28 ajouts au catalogue KEV du 11 au 17 décembre 2026 selon l'année de la CVE : 14 de 2026, dont Drupal et Vite ; 6 de 2025, dont Next.js et Grafana ; 4 de 2024, dont httpd et Argo CD ; 1 de 2023, Tomcat ; 3 de 2022. Les composants courants dans un cluster sont en orange, les autres produits en gris](images/2026-12-18-actu-cyber-semaine-kev-annees.webp)
*Sur les 22 ajouts du 16 décembre, 14 portent un numéro de CVE antérieur à 2026. Graphique Wardpod, données du catalogue KEV de la CISA, version 2026.12.17 du 17 décembre 2026.*

Le reste du [catalogue](https://github.com/cisagov/kev-data) de la semaine vise surtout l'infrastructure qui entoure les clusters : VMware vCenter Server (CVE-2026-123903, contournement d'authentification dans vmdir), Cisco ASA et FTD (CVE-2026-131524), FortiWeb (CVE-2026-142383), Barracuda ESG, Veeam Service Provider Console (deux CVE), SAP NetWeaver et ONLYOFFICE Workspace. PingAM (CVE-2026-133146) touche les déploiements auto-hébergés où l'inscription libre est ouverte dans le realm racine, y compris certains déploiements ForgeOps, selon la fiche. Pour les équipes PHP, la bibliothèque ADOdb (CVE-2025-46337) permet une injection SQL quand l'application se connecte à PostgreSQL et transmet des données utilisateur à `pg_insert_id()`.

## À corriger en premier

1. Drupal : 10.6.24, 11.4.15, 11.5.1 ou 12.0.1, puis `drush updatedb`.
2. Next.js auto-hébergé : 15.2.3, 14.2.25, 13.5.9 ou 12.3.5 au minimum, sinon filtrage de `x-middleware-subrequest` à l'Ingress.
3. Tomcat derrière un Ingress : 10.1.14, 11.0.0-M12 ou une 9.0 postérieure à 9.0.81.
4. Apache httpd : 2.4.72, qui couvre aussi les failles de mercredi.
5. Grafana : une des versions corrigées citées plus haut, et l'accès anonyme vérifié.
6. Argo CD resté en 2.9, 2.10 ou 2.11 : 2.11.3 au minimum.
7. Kubeflow Model Registry : 0.3.11.

Pour savoir laquelle de ces images tourne derrière un Ingress ou un LoadBalancer, Wardpod croise le KEV et l'EPSS avec l'exposition de chaque workload et les privilèges de ses conteneurs, puis classe le résultat de P1 à P4.

## Sources

- [Known Exploited Vulnerabilities, dépôt kev-data](https://github.com/cisagov/kev-data), CISA, version 2026.12.17 du 17 décembre 2026
- [CVE-2026-154269, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/154xxx/CVE-2026-154269.json), Drupal (CNA) et CISA-ADP, publié le 17 décembre 2026
- [GHSA-f82v-jwr5-mffw, Authorization Bypass in Next.js Middleware](https://github.com/advisories/GHSA-f82v-jwr5-mffw), GitHub Advisory Database, 21 mars 2025
- [CVE-2025-29927, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2025/29xxx/CVE-2025-29927.json), GitHub (CNA) et CISA-ADP, mis à jour le 17 décembre 2026
- [CVE-2024-37152, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2024/37xxx/CVE-2024-37152.json), GitHub (CNA) et CISA-ADP, mis à jour le 17 décembre 2026
- [CVE-2025-4123, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2025/4xxx/CVE-2025-4123.json), Grafana Labs (CNA) et CISA-ADP, mis à jour le 17 décembre 2026
- [CVE-2024-38474, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2024/38xxx/CVE-2024-38474.json), Apache Software Foundation (CNA) et CISA-ADP, mis à jour le 17 décembre 2026
- [CVE-2023-45648, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2023/45xxx/CVE-2023-45648.json), Apache Software Foundation (CNA) et CISA-ADP, mis à jour le 17 décembre 2026
- [GHSA-p4f5-76q4-ffq7, Vite: Network-exposed development server permits remote code execution](https://github.com/advisories/GHSA-p4f5-76q4-ffq7), GitHub Advisory Database, 16 décembre 2026
- [GHSA-r7g8-78wq-m666, Kubeflow Model Registry allows cross-tenant access through an overly broad Istio authorization policy](https://github.com/advisories/GHSA-r7g8-78wq-m666), GitHub Advisory Database, 11 décembre 2026
- [CVE-2026-63631, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/63xxx/CVE-2026-63631.json), GitHub (CNA) et CISA-ADP, publié le 10 décembre 2026
- [CVE-2026-153332: @kubernetes/client-node legacy gcp and azure auth providers bypass ExecCredentialPluginPolicy](https://github.com/kubernetes/kubernetes/issues/145015), Kubernetes, 16 décembre 2026
- [CVE-2026-153332, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/153xxx/CVE-2026-153332.json), Kubernetes (CNA), publié le 16 décembre 2026
- [Apache 2.4.72 corrige deux failles à 9,8 qui exigent HTTP/2](/blog/2026-12-16-apache-httpd-2472-http2), Wardpod, 16 décembre 2026
- [Vite au KEV : un serveur de dev exposé suffit pour exécuter du code](/blog/2026-12-12-vite-serveur-dev-kev), Wardpod, 12 décembre 2026

## Crédits des images

- 2026-12-18-actu-cyber-semaine-couverture.webp : graphique Wardpod, données du catalogue KEV de la CISA (version 2026.12.17) et des enregistrements CVE du dépôt cvelistV5.
- 2026-12-18-actu-cyber-semaine-kev-annees.webp : graphique Wardpod, données du catalogue KEV de la CISA (version 2026.12.17 du 17 décembre 2026).
