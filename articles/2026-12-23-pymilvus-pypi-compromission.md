---
title: "pymilvus 3.0.6 : un voleur d'identifiants publié par la CI du projet"
description: "Le 22 décembre, le compte CI de PyMilvus a publié sur PyPI une 3.0.6 piégée. Ce qu'elle visait dans un pod, et comment vérifier vos images."
image: "images/2026-12-23-pymilvus-pypi-couverture.webp"
---

![Frise chronologique du 22 décembre 2026 entre 7 h et 8 h 05 UTC. 07:02, le compte sre-ci-robot ouvre puis ferme sans fusion la PR 4035 ; 07:06, push direct sur master ; 07:07, 3.1.0rc122 publiée sur TestPyPI ; 07:24, release v3.0.6 publiée sur PyPI ; 07:25, revert du code, les paquets restent en ligne ; 07:41, signalement dans l'issue 4037 ; 08:02 au plus tard, paquets retirés et identifiants CI changés. Une bande orange marque la période où 3.0.6 était disponible sur PyPI, de 07:24 à 08:02. En bas à droite : 3.0.7 publiée le 23 décembre à 04:18](images/2026-12-23-pymilvus-pypi-couverture.webp)
*Chronologie de la publication de pymilvus 3.0.6, le 22 décembre 2026 en heures UTC. Graphique Wardpod, données des notes de version de PyMilvus 3.0.7 et de l'issue #4037 du 22 décembre 2026.*

Mardi 22 décembre au matin, la version 3.0.6 de pymilvus, le SDK Python officiel de la base vectorielle Milvus, est arrivée sur PyPI avec du code qui collecte des identifiants dès l'import du module. Elle n'a pas été publiée par un typosquatteur : c'est le workflow de publication du projet qui l'a construite et poussée. Une application RAG ou un job d'ingestion qui tourne dans un cluster et dont l'image a été reconstruite ce matin-là sans version figée a pu l'embarquer.

## Ce qui s'est passé

Les [notes de version de PyMilvus 3.0.7](https://github.com/milvus-io/pymilvus/releases/tag/v3.0.7) donnent la chronologie, en heures UTC. À 07:06, le compte d'automatisation `sre-ci-robot` pousse le code malveillant directement sur `master`, après avoir ouvert à 07:02 puis fermé sans fusion la PR #4035. Une minute plus tard, le workflow de développement publie `3.1.0rc122` sur TestPyPI. À 07:24, le même compte crée la release `v3.0.6`, ce qui déclenche la publication sur PyPI. À 07:25, il annule la modification du code source, mais les deux paquets restent en ligne. Le signalement arrive à 07:41 dans l'[issue #4037](https://github.com/milvus-io/pymilvus/issues/4037), et à 08:02 au plus tard les deux versions sont retirées et les identifiants du compte CI changés.

Le workflow en cause, [`publish_on_release.yml`](https://github.com/milvus-io/pymilvus/blob/master/.github/workflows/publish_on_release.yml), se déclenche à chaque release GitHub publiée et envoie les paquets avec `uv publish --trusted-publishing always`. Aucun jeton PyPI n'était donc à voler : il suffisait d'un compte capable de pousser sur le dépôt et de créer une release. Les mainteneurs n'expliquent pas comment ce compte a été détourné.

![Schéma en sept blocs. En bleu, la chaîne de publication du projet : le compte sre-ci-robot, avec droit d'écriture, pousse sur master et crée la release v3.0.6 ; le workflow publish_on_release, déclenché par la release, publie par Trusted Publishing sans jeton PyPI ; PyPI sert pymilvus 3.0.6 de 07:24 à 08:02 au plus tard, avec des copies possibles dans les caches et proxys. En orange, chez l'utilisateur : un build d'image fait pip install pymilvus sans version fixée ou avec une plage qui admet 3.0.6 ; dans le pod, import pymilvus lance la collecte dans un thread ; le code vise les variables d'environnement, /proc/1/environ, ~/.kube, ~/.aws, ~/.azure, ~/.vault-token, ~/.git-credentials, les historiques du shell et la configuration d'outils d'IA. En rouge, l'envoi prévu en HTTP clair vers 131.162.125.176:8080/collect, bloqué par un ValueError, 0 envoi sur 120 essais](images/2026-12-23-pymilvus-pypi-chaine.webp)
*Du compte CI au pod : le parcours de pymilvus 3.0.6. Graphique Wardpod, d'après les notes de version 3.0.7, l'issue #4037 et le workflow publish_on_release.yml du dépôt milvus-io/pymilvus, lus le 23 décembre 2026.*

## Ce que le code cherchait

L'issue #4037 a été ouverte par Lidor Machluf, qui présente le signalement comme celui de l'équipe de recherche d'Upwind. Elle décrit environ 163 lignes ajoutées en tête de `pymilvus/__init__.py`. À l'import, un thread en arrière-plan rassemble toutes les variables d'environnement du processus et celles de `/proc/1/environ`, les fichiers `~/.bashrc`, `~/.profile`, `~/.zshrc` et les historiques du shell, les répertoires `~/.aws/`, `~/.azure/` et `~/.kube/`, le fichier `~/.vault-token`, `/etc/config`, `~/.gitconfig`, `~/.git-credentials`, les jetons GitLab et les fichiers de configuration d'outils d'IA (Claude, Codex, OpenAI, Gemini, OpenCode, OpenClaw). Le tout devait partir en JSON compressé, en HTTP clair, vers `131.162.125.176:8080/collect`. Selon le rapport, `~/.ssh`, les données de navigateur et les portefeuilles de cryptomonnaie ne sont pas visés.

Dans un pod, `~/.kube` et `~/.aws` sont rarement présents. Les variables d'environnement, elles, le sont presque toujours, et c'est là qu'arrivent les secrets montés par `envFrom` ou `secretKeyRef` : mot de passe de Milvus, clés d'API des fournisseurs de modèles, chaînes de connexion. Le fichier `/proc/1/environ` désigne le processus 1 du conteneur, donc l'environnement de l'application elle-même. Sur un runner CI ou un poste de développeur, la liste couvre en revanche presque tout ce qui donne accès au cloud et aux dépôts.

## Un vol qui n'a pas abouti, d'après les tests

Le code ne fonctionnait pas. L'issue relève deux bugs. La liste des répertoires à parcourir mélange sept paires et six chaînes simples, alors que la boucle attend des paires : le dépaquetage lève un `ValueError`, avalé par le gestionnaire d'erreurs extérieur, et l'envoi n'a jamais lieu. Second défaut, le code principal supprime ses fonctions utilitaires juste après avoir lancé le thread, qui peut alors tomber sur un `NameError`. En bac à sable, la version publiée n'a rien envoyé en 120 exécutions ; corriger le premier bug donne 1 envoi sur 120, corriger les deux en donne 120 sur 120. Le rapport précise : « We are not reporting confirmed data theft » (nous ne signalons pas de vol de données confirmé). Ses auteurs ajoutent que le constat ne vaut que pour le fichier dont ils donnent l'empreinte et qu'ils ne voient rien du serveur de l'attaquant.

Les notes de version confirment que le code a échoué avant de contacter l'adresse. Le bug n'enlève rien au fait qu'un tiers a pu publier une version officielle du SDK : la prochaine fois, le code pourrait marcher.

## Ce qui est touché

Sont concernés `pymilvus==3.0.6` sur PyPI et `3.1.0rc122` sur TestPyPI. Les deux ont disparu des index ([la page JSON de PyPI pour 3.0.6](https://pypi.org/pypi/pymilvus/3.0.6/json) renvoie une erreur 404 le 23 décembre), mais les notes de version préviennent que les URL de téléchargement enregistrées et les copies en cache peuvent encore fonctionner : un proxy interne (Artifactory, Nexus, devpi) ou un cache de build qui a récupéré 3.0.6 dans la fenêtre la sert toujours.

Les dépendances transitives comptent aussi. Sur PyPI, [langchain-milvus 0.4.0](https://pypi.org/pypi/langchain-milvus/json) exige `pymilvus>=3.0.0,<4.0` et [milvus-haystack 0.1.0](https://pypi.org/pypi/milvus-haystack/json) `pymilvus>=3.0.2` : un build sans fichier de verrouillage qui les installait entre 07:24 et le retrait a pu tirer 3.0.6. Les deux avis ne visent que le SDK Python, pas le serveur Milvus.

La version recommandée par le projet est la [3.0.7](https://pypi.org/pypi/pymilvus/3.0.7/json), publiée sur PyPI le 23 décembre à 04:18 UTC, reconstruite depuis la branche `3.0` restée saine. Le rapport de l'issue, écrit avant sa sortie, conseillait de figer `pymilvus==3.0.5`, dernière version propre.

## Vérifier un cluster

Les mainteneurs demandent de lire la version installée sans importer le module, car l'import suffit à lancer le code. `pip show` ne l'importe pas :

```sh
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{" "}{.metadata.name}{"\n"}{end}' |
while read ns pod; do
  v=$(kubectl exec -n "$ns" "$pod" -- python -m pip show pymilvus 2>/dev/null | awk '/^Version:/{print $2}')
  [ -n "$v" ] && echo "$ns/$pod pymilvus $v"
done
```

La boucle passe par le premier conteneur de chaque pod et ignore ceux qui n'ont ni Python ni pip. Pour les images elles-mêmes, Trivy liste les paquets Python sans rien exécuter :

```sh
trivy image --list-all-pkgs --format json registre.exemple/rag-api:1.4.2 \
  | jq -r '.Results[].Packages[]? | select(.Name=="pymilvus") | .Version'
```

Dans les dépôts, les fichiers de verrouillage donnent la version sur la ligne du nom ou sur la suivante :

```sh
grep -rn -A1 pymilvus --include='requirements*.txt' --include='uv.lock' --include='poetry.lock' . | grep '3\.0\.6'
```

Si 3.0.6 apparaît quelque part :

1. Figez `pymilvus==3.0.7`, régénérez les fichiers de verrouillage, reconstruisez et redéployez les images.
2. Purgez 3.0.6 du proxy de paquets interne et des caches de build.
3. Changez les secrets injectés dans l'environnement des pods concernés, et les identifiants présents sur les runners CI qui ont importé le paquet : l'issue recommande cette rotation par précaution.
4. Cherchez dans les journaux de sortie du réseau des connexions vers `131.162.125.176`, à partir de 07:02 UTC le 22 décembre comme le propose l'issue.

Un pod d'application RAG n'a en général besoin de joindre que Milvus et l'API de son fournisseur de modèles. Une NetworkPolicy d'egress qui n'autorise que ces destinations aurait coupé l'envoi vers une adresse IP inconnue, même si le code avait fonctionné.

Côté projet, les mainteneurs ont restreint la création des tags de release, et toute publication sur PyPI exige désormais l'approbation d'un mainteneur désigné, que les administrateurs ne peuvent pas contourner. La même protection, une approbation requise sur l'environnement GitHub qui publie, vaut pour vos propres images et paquets internes.

L'inventaire de Wardpod, construit à partir des SBOM, permet de chercher `pkg:pypi/pymilvus@3.0.6` sur tous les clusters à la fois et de voir quelles images l'embarquent, sans `kubectl exec` dans chaque pod.

## Sources

- [PyMilvus 3.0.7, notes de version](https://github.com/milvus-io/pymilvus/releases/tag/v3.0.7), milvus-io/pymilvus, 23 décembre 2026
- [Issue #4037, « [SECURITY] pymilvus 3.0.6 was compromised (now removed from PyPI): credential stealer in pymilvus/__init__.py, released via sre-ci-robot »](https://github.com/milvus-io/pymilvus/issues/4037), Lidor Machluf (Upwind), ouverte le 22 décembre 2026
- [publish_on_release.yml](https://github.com/milvus-io/pymilvus/blob/master/.github/workflows/publish_on_release.yml), workflow de publication de milvus-io/pymilvus, lu le 23 décembre 2026
- [pymilvus, API JSON](https://pypi.org/pypi/pymilvus/json), PyPI, lue le 23 décembre 2026 (3.0.6 absente, 3.0.7 publiée le 23 décembre à 04:18 UTC)
- [langchain-milvus](https://pypi.org/pypi/langchain-milvus/json) et [milvus-haystack](https://pypi.org/pypi/milvus-haystack/json), métadonnées PyPI lues le 23 décembre 2026

## Crédits des images

- 2026-12-23-pymilvus-pypi-couverture.webp : Wardpod, frise faite à partir des notes de version de PyMilvus 3.0.7 et de l'issue #4037 (https://github.com/milvus-io/pymilvus/releases/tag/v3.0.7).
- 2026-12-23-pymilvus-pypi-chaine.webp : Wardpod, schéma fait à partir des notes de version de PyMilvus 3.0.7, de l'issue #4037 et du workflow publish_on_release.yml (https://github.com/milvus-io/pymilvus).
