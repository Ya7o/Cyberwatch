---
name: cyberwatch-logo-maj
description: Repère, récupère et intègre les logos manquants des organisations de La Réunion et Mayotte dans le Panorama et la frise chronologique de Cyberwatch. Utiliser pour une mise à jour des logos ou un contrôle de couverture.
---

# Mettre à jour les logos Cyberwatch

## Repérer les manques

Depuis la racine du dépôt, lire AGENTS.md et vérifier la branche et les changements locaux. Travailler sur les dernières données publiées disponibles sur main, en préservant les travaux en cours. Ne déclencher ni collecte ni purge.

```sh
node .agents/skills/cyberwatch-logo-maj/scripts/audit.cjs
```

Le script applique la sélection du Panorama sur toutes les années, candidats inclus. Examiner les dossiers retenus en priorité. Une admission ACCEPTED ne garantit pas la confirmation de la cyberattaque. Pour un audit seul, restituer la liste et s’arrêter ici.

## Identifier et intégrer

1. Vérifier les alias dans assets/logos/index.json et le contexte de chaque incident dans assets/data/facts.json. Réutiliser le logo existant si la même entité est publiée sous un autre nom.
2. Chercher le logo sur le site officiel ou dans le dossier de presse. À défaut, recouper une source secondaire avec l’identité, le territoire et l’activité de l’organisation. Conserver les liens pour le compte rendu. En cas de doute ou d’homonyme, conserver les initiales et signaler le manque.
3. Télécharger le visuel en dehors du dépôt, vérifier son format et l’inspecter. Préparer un PNG lisible sur la carte blanche, sans déformation. Préférer une variante officielle sombre si le logo est blanc. Vérifier le résultat en miniature.
4. Placer le fichier dans assets/logos/ avec un nom en minuscules séparées par des tirets. Compléter le champ logo vide ou ajouter une entrée avec nom, logo et organisations. Inclure le libellé exact publié dans organisations, sans doublon. Ne modifier ni les incidents ni les données générées.

## Vérifier et livrer

Relancer le script et comparer les manques avant et après. Vérifier chaque nouveau logo dans le mur et la frise de l’année concernée, en activant les candidats si nécessaire.

```sh
python -m pytest tests/test_panorama.py -q
git diff --check
git status --short
```

Respecter les consignes de publication de la demande. Pour un push sur main, vérifier la branche distante après envoi, sans forcer. Résumer les logos ajoutés, leurs sources, les manques restants, les tests et l’état de publication. Signaler les contrôles impossibles.
