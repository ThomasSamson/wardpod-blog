---
title: "Une requête sans identifiants suffit à arrêter istiod"
description: "Istio corrige sept CVE dans ses versions 1.32.1, 1.31.5 et 1.30.9 : un plantage d'istiod sans authentification et une usurpation d'identité via istio-csr."
image: images/2026-12-09-istio-istiod-couverture.webp
---

![Barres horizontales des sept CVE du bulletin ISTIO-SECURITY-2026-010, classées par score CVSS annoncé par Istio, avec la condition pour être touché. En bleu, les dénis de service d'istiod : CVE-2026-145368 à 8,6, toutes installations potentiellement touchées ; CVE-2026-145372, 145370 et 145371 à 7,7, qui demandent Gateway API désactivée ou le droit de créer une RequestAuthentication ou un ServiceEntry. En orange, l'usurpation d'identité CVE-2026-145366 à 8,2, avec un signataire externe comme istio-csr. En violet, CVE-2026-145367 à 6,8 en mode ambient et CVE-2026-145369 à 6,4](images/2026-12-09-istio-istiod-couverture.webp)
*Les sept CVE du bulletin et ce qu'il faut pour être concerné. Graphique Wardpod, données du bulletin ISTIO-SECURITY-2026-010 du 2 décembre 2026.*

Le projet Istio a publié le 2 décembre le [bulletin ISTIO-SECURITY-2026-010](https://istio.io/latest/news/security/istio-security-2026-010/) et trois versions correctives : 1.32.1, 1.31.5 et 1.30.9. Sur les sept CVE, une seule concerne potentiellement toutes les installations : un message xDS mal formé fait planter istiod, sans identifiants, depuis n'importe quel pod qui joint son port 15010. Une autre permet, avec un signataire de certificats externe comme cert-manager `istio-csr`, de se faire passer pour un autre compte de service et, dans certaines configurations, de récupérer la clé de la CA du maillage.

## Le plantage d'istiod, CVE-2026-145368

L'[avis GHSA-r567-vfff-9c27](https://github.com/advisories/GHSA-r567-vfff-9c27) décrit le mécanisme. Un proxy signale qu'il refuse une configuration en envoyant un NACK, c'est-à-dire une requête de découverte avec le champ `error_detail` rempli. Si ce NACK porte sur un type de ressource auquel le flux n'a jamais souscrit, par exemple `Cluster`, istiod déréférence un pointeur nul et le processus s'arrête, car aucun intercepteur ne rattrape la panique sur les flux xDS. Répéter la requête maintient istiod en `CrashLoopBackOff`.

Deux ports y mènent. Le port 15010 sert xDS en clair et n'authentifie pas le client (`XDS_AUTH_PLAINTEXT` vaut `false` par défaut). Le port 15012 exige le mTLS, mais accepte n'importe quelle identité valide du maillage.

![Schéma : un pod quelconque qui joint istiod passe par le port 15010, xDS en clair sans authentification, qu'une NetworkPolicy peut fermer ; un pod qui a une identité du maillage passe par le port 15012 en mTLS, où seule la mise à jour protège. Les deux chemins mènent à istiod qui plante et redémarre en boucle, avec trois effets : configuration et politiques de sécurité qui ne se propagent plus, émission des certificats bloquée, webhooks d'injection et de validation en échec](images/2026-12-09-istio-istiod-ports.webp)
*Les deux ports d'istiod concernés par CVE-2026-145368. Schéma Wardpod d'après le bulletin ISTIO-SECURITY-2026-010 du 2 décembre 2026 et l'avis GHSA-r567-vfff-9c27.*

Pendant qu'istiod est à terre, d'après l'avis, les changements de configuration ne se propagent plus, y compris les mises à jour de politiques de sécurité, l'émission de certificats est bloquée et les webhooks d'injection de sidecar et de validation échouent. Dans un déploiement multi-cluster qui partage un plan de contrôle, une requête suffit à le couper pour tous les clusters servis. L'avis ne retient aucun impact sur la confidentialité ni sur l'intégrité.

Sur la note, les sources divergent. Le bulletin d'Istio et l'avis GitHub donnent 8,6 en CVSS 3.1, sans privilège requis. L'[enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/145xxx/CVE-2026-145368.json) publié le 4 décembre par GitHub, autorité de numérotation, retient 7,7 avec des privilèges faibles. L'écart recoupe celui des deux ports : 15010 ne demande rien, 15012 demande une identité du maillage.

## L'usurpation d'identité, CVE-2026-145366

L'[avis GHSA-jjv7-h974-mjch](https://github.com/advisories/GHSA-jjv7-h974-mjch) (8,2 selon Istio) ne concerne que les maillages dont les certificats sont signés par un signataire externe qui recopie les SAN de la demande dans le certificat. La fonction d'Istio qui extrait les identités lisait le numéro de balise ASN.1 sans regarder sa classe : un SAN mal encodé, invisible pour la bibliothèque `crypto/x509` de Go et donc pour la vérification du signataire, était quand même lu par istiod comme une seconde identité. Un pod pouvait ainsi obtenir un certificat portant sa vraie identité plus celle d'un autre compte de service, puis, selon les droits RBAC du compte usurpé, lire par SDS la clé privée TLS d'un autre namespace. Dans la disposition documentée d'`istio-csr` avec un émetteur CA de cert-manager, l'avis indique que l'attaquant récupère la clé de signature active de la CA et peut fabriquer des identités reconnues dans tout le maillage. L'avis précise que la CA intégrée d'Istio et les `cacerts` branchés ne sont pas touchés, et que la correction concerne istiod et ztunnel. La faille a été signalée par Dave Aitel, d'OpenAI Security Research.

## Les cinq autres, et qui est concerné

D'après la section « Am I Impacted? » du bulletin, les autres CVE demandent une condition précise :

- CVE-2026-145372 (7,7) plante istiod quand le support de Gateway API est désactivé (`PILOT_ENABLE_GATEWAY_API=false`), avec de simples droits sur un namespace ;
- CVE-2026-145370 (7,7) fait tuer istiod faute de mémoire par une réponse JWKS démesurée, si des utilisateurs non fiables peuvent créer ou modifier une `RequestAuthentication` ;
- CVE-2026-145371 (7,7) le plante avec un `ServiceEntry` DNS sans endpoint, si vous utilisez des waypoints et que des utilisateurs non fiables peuvent créer des `ServiceEntry` ;
- CVE-2026-145367 (6,8) : en mode ambient, ztunnel n'appliquait pas les champs de trust domain des `AuthorizationPolicy`, si bien qu'une règle `DENY` pouvait rester sans effet ; sidecars et waypoints ne sont pas touchés ;
- CVE-2026-145369 (6,4) vise les annotations internes `internal.istio.io/…`, utilisables pour une élévation de privilèges par qui peut créer des ressources Istio.

Les versions touchées, selon les enregistrements CVE : de 1.30.0 à 1.30.8, de 1.31.0 à 1.31.4 et 1.32.0. Le bulletin ne parle pas des branches plus anciennes ; la 1.29 n'est plus maintenue depuis le 15 octobre, d'après le [bulletin ISTIO-SECURITY-2026-007](https://istio.io/latest/news/security/istio-security-2026-007/).

## Faut-il passer devant le reste ?

Aucune de ces CVE ne figure au [catalogue KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) de la CISA (version 2026.12.08 du 8 décembre) et le bulletin ne signale pas d'exploitation. L'[EPSS de FIRST](https://api.first.org/data/v1/epss?cve=CVE-2026-145368,CVE-2026-145366) du 8 décembre donne 1,05 % de probabilité d'exploitation pour CVE-2026-145368 (66e centile) et 0,48 % pour CVE-2026-145366. Pour CVE-2026-145368, l'avis parle de « any workload that can reach istiod » (toute charge qui peut joindre istiod) ; sa preuve de concept passe par un `kubectl port-forward`. Il faut donc déjà un pied dans le cluster.

C'est justement le scénario à prendre au sérieux. Une application compromise, une image de CI piégée ou un locataire d'un cluster partagé suffit pour couper le plan de contrôle du maillage, et pendant ce temps aucune politique de sécurité corrigée ne part vers les proxies. Sans exploitation connue, nous la placerions dans le prochain cycle de mises à jour, mais tout de suite pour les clusters partagés entre équipes ou ceux qui utilisent `istio-csr`.

## Que faire dans le cluster

Commencez par relever la version du plan de contrôle et des proxies :

```sh
istioctl version
kubectl -n istio-system get deploy \
  -o custom-columns=NAME:.metadata.name,IMAGE:.spec.template.spec.containers[0].image
```

Cherchez ensuite si `istio-csr` tourne quelque part, ce qui fait passer CVE-2026-145366 en tête :

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.spec.containers[*].image}{"\n"}{end}' | grep -i istio-csr
```

La correction tient en une montée de version : 1.32.1, 1.31.5 ou 1.30.9, ztunnel compris en mode ambient. Les [notes de la 1.32.1](https://istio.io/latest/news/releases/1.32.x/announcing-1.32.1/) demandent trois vérifications avant de mettre à jour. En ambient, relisez les `AuthorizationPolicy` qui utilisent les trust domains ou des `principals` : ztunnel les applique désormais, elles peuvent laisser passer plus ou moins de trafic et même tout refuser dans leur périmètre. Les réponses JWKS de plus de 1 Mio sont maintenant rejetées (réglage `PILOT_JWKS_RESOLVER_MAX_RESPONSE_BYTES`). Enfin, les annotations `internal.istio.io/gateway-semantics` et `internal.istio.io/service-account-name` doivent disparaître de vos ressources Istio. Les commandes ci-dessous couvrent les politiques et, à titre d'exemple, trois types de ressources :

```sh
kubectl get authorizationpolicies.security.istio.io -A -o yaml | grep -nE 'trustDomains|notTrustDomains|source.trustDomain'
kubectl get gateways.networking.istio.io,virtualservices.networking.istio.io,serviceentries.networking.istio.io -A -o yaml | grep -n 'internal.istio.io/'
```

En attendant, l'avis GHSA-r567-vfff-9c27 propose de fermer le port 15010 par NetworkPolicy : sidecars et gateways se connectent par défaut sur 15012 et n'en ont pas besoin. Une NetworkPolicy en entrée n'autorise que ce qu'elle liste, donc relevez d'abord les ports du service et les labels des pods d'istiod, et gardez tous les ports sauf 15010 :

```sh
kubectl -n istio-system get svc istiod -o jsonpath='{range .spec.ports[*]}{.name} {.port}->{.targetPort}{"\n"}{end}'
kubectl -n istio-system get pods --show-labels | grep istiod
```

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: istiod-sans-xds-en-clair
  namespace: istio-system
spec:
  podSelector:
    matchLabels:
      app: istiod   # à vérifier avec --show-labels
  policyTypes: ["Ingress"]
  ingress:
    - ports:
        - port: 15012
        # ajoutez ici chaque autre targetPort relevé, sauf 15010
```

Essayez-la d'abord hors production : si un outil interne lit xDS sur 15010, il cessera de fonctionner. Cette règle ne protège pas le port 15012. Contre CVE-2026-145370, 145371 et 145369, réservez la création de `RequestAuthentication`, de `ServiceEntry` et des autres ressources Istio aux administrateurs du maillage, et vérifiez ce qu'un compte de service applicatif peut faire :

```sh
kubectl auth can-i create serviceentries.networking.istio.io -n <namespace> --as=system:serviceaccount:<namespace>:<compte>
kubectl auth can-i create requestauthentications.security.istio.io -n <namespace> --as=system:serviceaccount:<namespace>:<compte>
```

L'inventaire de Wardpod, tiré des SBOM, retrouve les images d'istiod et de ztunnel et leur version sur tous vos clusters, ce qui dit en une recherche lesquels tournent encore en 1.32.0 ou avant 1.31.5.

## Sources

- [ISTIO-SECURITY-2026-010](https://istio.io/latest/news/security/istio-security-2026-010/), Istio, 2 décembre 2026 (lu dans le [dépôt source du site](https://github.com/istio/istio.io/blob/master/content/en/news/security/istio-security-2026-010/index.md))
- [Announcing Istio 1.32.1](https://istio.io/latest/news/releases/1.32.x/announcing-1.32.1/), Istio, 2 décembre 2026 ; notes équivalentes pour [1.31.5](https://istio.io/latest/news/releases/1.31.x/announcing-1.31.5/) et [1.30.9](https://istio.io/latest/news/releases/1.30.x/announcing-1.30.9/)
- [ISTIO-SECURITY-2026-007](https://istio.io/latest/news/security/istio-security-2026-007/), Istio, 15 octobre 2026
- [GHSA-r567-vfff-9c27, istiod crash (DoS) on an xDS NACK for an unsubscribed resource type](https://github.com/advisories/GHSA-r567-vfff-9c27), GitHub Advisory Database, 4 décembre 2026
- [GHSA-jjv7-h974-mjch, Workload identity impersonation via a mis-encoded SAN](https://github.com/advisories/GHSA-jjv7-h974-mjch), GitHub Advisory Database, 4 décembre 2026
- [CVE-2026-145368, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/145xxx/CVE-2026-145368.json), GitHub (CNA), 4 décembre 2026
- [CVE-2026-145366, enregistrement CVE](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/145xxx/CVE-2026-145366.json), GitHub (CNA), 4 décembre 2026
- [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), CISA, version 2026.12.08
- [API EPSS](https://api.first.org/data/v1/epss?cve=CVE-2026-145368,CVE-2026-145366), FIRST, scores du 8 décembre 2026

## Crédits des images

- `2026-12-09-istio-istiod-couverture.webp` : Wardpod, graphique réalisé à partir du bulletin ISTIO-SECURITY-2026-010 ([istio.io](https://istio.io/latest/news/security/istio-security-2026-010/))
- `2026-12-09-istio-istiod-ports.webp` : Wardpod, schéma réalisé à partir de l'avis [GHSA-r567-vfff-9c27](https://github.com/advisories/GHSA-r567-vfff-9c27)
