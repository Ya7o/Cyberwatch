"""Description métier accolée au nom de la victime dans un article.

Les articles présentent presque toujours leur victime par l'une de trois
tournures : une apposition (« Acme, enseigne spécialisée dans… »), une copule
(« Acme est un éditeur de… ») ou un descripteur antéposé (« l'hebdomadaire
Acme »). Ce module isole cette description et elle seule : le reste de la phrase
— un prestataire piraté, le récit de l'attaque — ne peut ni la valider ni la
faire rejeter.

Fonctions pures, sans réseau : elles sont rejouées à la lecture d'un fait.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from functools import lru_cache

from . import config

MAX_DESCRIPTION_CHARS = 200
_MAX_SENTENCE_CHARS = 600

#: Noms qui disent un métier à eux seuls : « l'hebdomadaire Acme » suffit.
_SPECIFIC = (
    r"magazines?|hebdomadaires?|quotidiens?|mensuels?|bimestriels?|trimestriels?|journal|journaux|revues?|"
    r"medias?|radios?|webradios?|musees?|theatres?|cinemas?|bibliotheques?|mediatheques?|"
    r"fabricants?|manufactures?|grossistes?|transporteurs?|hebergeurs?|assureurs?|courtiers?|banques?|neobanques?|mutuelles?|"
    r"pharmacies?|cliniques?|hopital|hopitaux|restaurants?|hotels?|campings?|librairies?|"
    r"mairies?|ecoles?|universites?|lycees?|colleges?"
)
#: Noms vides de métier : ils ne valent que par leur complément.
_GENERIC = (
    r"entreprises?|societes?|groupes?|enseignes?|marques?|maisons?|boutiques?|magasins?|applications?|"
    r"plateformes?|logiciels?|services?|reseaux?|cooperatives?|associations?|federations?|syndicats?|"
    r"organismes?|organisations?|institutions?|instituts?|agences?|cabinets?|etablissements?|portails?|"
    r"laboratoires?|centres?|salles?|clubs?|compagnies?|studios?|parcs?|stations?|offices?|fondations?|"
    r"concessionnaires?|bailleurs?|promoteurs?|constructeurs?|producteurs?|distributeurs?|editeurs?|"
    r"operateurs?|fournisseurs?|gestionnaires?|specialistes?|geants?|leaders?|acteurs?|chaines?|sites?|guides?|"
    r"start-ups?|startups?|fintechs?|communes?"
)
_DETERMINER = r"(?:(?:l'une? des|une? des|parmi les|le|la|les|une?|des|du|de la)\s+|(?:de\s+)?l'\s*|d'une?\s+)"
_ADJECTIVES = (
    r"(?:(?:\d+|deux|trois|principa(?:l|les?|ux)|grande?s?|importante?s?|plus|premiere?s?|celebres?|jeunes?|"
    r"petite?s?|nouvel(?:le)?s?|nouveaux?|ancien(?:ne)?s?|vastes?|dernieres?|tres)\s+)*"
)
_NOUN_PHRASE = re.compile(
    rf"(?:{_DETERMINER})?{_ADJECTIVES}(?:(?P<specific>{_SPECIFIC})|(?P<generic>{_GENERIC}))(?!\w)"
)
#: Fin de la description : le verbe de la victime, une relative, une ponctuation
#: forte, ou un complément qui ne parle plus d'elle (maison mère, clientèle,
#: lieu, date). Le métier est toujours énoncé avant.
_END = re.compile(
    r"\s*(?:,\s*(?:est|sont|a|ont|ete|vient|fait|font|se|s'|confirme\w*|annonce\w*|informe\w*|alerte\w*|avertit|"
    r"previent|apparait|figure\w*|rejoint|signale\w*|indique\w*|subit|reconnait|affirme\w*|declare\w*|voit|doit|"
    r"deja|victime\w*|vise\w*|touche\w*|cible\w*|a son tour|dans|depuis|ce|cette|avec|et|egalement|notamment connue?s?|"
    r"commence\w*|prend|presente\w*|proposant)(?!\w)"
    r"|[,\s]\s*(?:qui|que|dont|ou l'on)(?!\w)"
    r"|[;!?:]|\.(?=\s|$)"
    r"|[,\s]\s*(?:appartenant|filiale|detenue?s?|propriete|membre|issue?s?|integree?s?|editee?s?|exploitee?s?|"
    r"utilisee?s?|soutenue?s?|developpee?s?|geree?s?|portee?s?|connue?s?)(?=\s+(?:a|au|aux|du|de|par|sous|pour)(?!\w))"
    r"|[,\s]\s*(?:destinee?s?|dediee?s?|consacree?s?|a destination)(?=\s+(?:\w+\s+){0,2}(?:a|au|aux|des?|du)(?!\w))"
    r"|[,\s]\s*(?:implantee?s?|situee?s?|basee?s?|installee?s?|presente?s?|creee?s?|fondee?s?|lancee?s?|"
    r"disponibles?|disposant)(?=\s)"
    r"|\s+(?:les\s+)?plus connue?s?(?!\w)|\s+aupres d"
    r"|\s+dans le (?:monde|nord|sud|departement|pays)|\s+au monde)"
)
#: Un récit d'attaque ou une alternative (« une banque ou un prestataire ») ne
#: présente pas la victime.
_NOT_A_DESCRIPTION = re.compile(
    r"\b(?:victimes?|cibles?|ciblee?s?|touchee?s?|concernee?s?|piratee?s?|attaquee?s?|attaquants?|compromis\w*|"
    r"intrusion|cyber(?:attaque|crimin)\w*|failles?|fuites?|rancongiciels?|ransomware|incidents?|violation\w*|"
    r"exfiltr\w*|revendiqu\w*|hackers?|pirates?|ou|et non|et d'autres|est|sont|ont|avait|etait|son|sa|ses|leurs?)\b"
)
#: Complément qui nomme un métier. « du groupe X » et « de L'Oréal » situent la
#: victime dans une structure sans dire ce qu'elle fait.
_COMPLEMENT = re.compile(
    r"\s(?:specialisee?s?|chargee?s?|permettant(?:\s+(?:de|a|aux?)(?!\w)|\s+d')?|en charge|(?:de\s+la|de|du|des|en|dans)(?=\s)|de\s+l'|d')\s*"
    r"(?!(?:ligne|france|belgique|suisse|europe|reference|cette|la region)(?!\w))"
    r"(?!(?:groupe|entreprise|societe|marque|operateur|maison mere|reseau|enseigne)(?!\w))(?P<object>[a-z]\w{2,}|l')"
)
_THIRD_PARTY_SUBJECT = (
    r"(?:prestataire|fournisseur|partenaire|filiale|editeur|hebergeur|sous-traitant|client|maison mere|"
    r"proprietaire|concurrent|dirigeant|directeur|fondateur|president|groupe)"
)
#: Ce qui peut précéder le nom sans déplacer l'apposition vers un autre sujet :
#: « le prestataire de Luron, un éditeur… » décrit le prestataire.
_FOREIGN_APPOSITION = re.compile(
    rf"(?:{_THIRD_PARTY_SUBJECT} (?:\w+ ){{0,2}}(?:de|du|des|d'|de la|de l')|passer pour|au nom de|nom de|via|et|ou)\s*$"
)
#: La copule exige que la victime soit le sujet, en tête ou après une incise.
_COPULA_PREFIX = re.compile(r"(?:^|[,:]|(?:^|\s)(?:que|car|mais|or|pourtant|toutefois|effet))\s*$")
_LINK = re.compile(
    r"\s*,\s*|\s+(?P<copula>est devenue?|est|sont|constitue|reste|demeure)\s+(?!pas(?!\w))"
)
#: Un descripteur antéposé est un groupe nominal nu : ni verbe, ni préposition
#: finale, sans quoi il décrit autre chose que le nom qui suit.
_BROKEN_PREFIX = re.compile(
    r"\b(?:a|as|ont|par|contre|que|qui|dont|comme|chez|avec|sur|pour|apres|avant|sous|ayant|\w+ant|(?:annonc|affirm|indiqu|confirm|expliqu|recommand|exploit|propos)\w*)\b"
    r"|,|(?:\bet|\bde|\bdu|\bdes|\bla|\ble|\bles|\ba|\bau|\baux|\ben|d'|l')\s*$"
)
_ARTICLES = {"le", "la", "les", "l"}
_ANY = r"(?:[\w'-]+\s+){0,4}"
#: Métier → secteur, lu dans l'ordre. Le nom qui porte la description décide ;
#: son complément ne sert qu'à préciser une tête trop large (« enseigne de
#: restauration », « spécialiste de l'assurance »). Une description absente de
#: cette table reste une preuve : c'est le rapprochement sémantique qui la classe.
_TRADES: tuple[tuple[str, str], ...] = (
    (config.SECTOR_CULTURE, r"(?:magazine|hebdomadaire|quotidien|mensuel|bimestriel|trimestriel|journal|journaux|revue|"
                            r"media|radio|webradio|musee|theatre|cinema|bibliotheque|mediatheque|librairie)s?"),
    (config.SECTOR_CULTURE, rf"(?:reseau|portail) {_ANY}(?:de lecture publique|de (?:mediatheques|bibliotheques|medias))"),
    (config.SECTOR_CULTURE, r"guides? (?:culturels?|des sorties)|chaines? (?:\w+ )?(?:de television|d'information)"),
    (config.SECTOR_TECH, rf"(?:editeur|fournisseur|specialiste|leader)s? {_ANY}(?:de |d'|des )(?:une |un )?(?:\w+ )?"
                         r"(?:logiciels?|solutions? (?:logicielles?|numeriques?|de cybersecurite))"),
    (config.SECTOR_TECH, r"(?:operateur|fournisseur)s? (?:\w+ ){0,2}(?:telephoniques?|telecoms?|mobiles?|de telephonie|"
                         r"de telecommunications?|internet|d'acces a internet)"),
    (config.SECTOR_TECH, rf"(?:entreprise|societe|specialiste|operateur)s? {_ANY}(?:des |dans les )(?:services |solutions )"
                         r"(?:telecoms?|informatiques?|de telecommunications?)"),
    (config.SECTOR_TECH, r"gestionnaires? de mots de passe|hebergeurs? (?:\w+ )?(?:web|cloud|de sites|informatiques?)"),
    (config.SECTOR_TECH, rf"(?:geant|specialiste|leader|acteur|editeur)s? {_ANY}(?:de la facturation electronique|"
                         r"du logiciel|des logiciels|de la cybersecurite|du cloud)"),
    (config.SECTOR_FINANCE, r"(?:neobanque|banque|assureur|mutuelle)s?"),
    (config.SECTOR_FINANCE, rf"(?:application|plateforme|specialiste|courtier|compagnie|societe|entreprise|offre)s? {_ANY}"
                            r"(?:dans |de |d'|des |en )(?:l'|la |les )?(?:epargne|investissement|assurances?|garanties contre)"),
    (config.SECTOR_HEALTH, r"(?:pharmacie|clinique|hopital|hopitaux)s?|sites? (?:\w+ )?de pharmacie|"
                           r"laboratoires? (?:\w+ )?de biologie"),
    (config.SECTOR_HEALTH, r"fabricants? (?:\w+ )?(?:de |d')(?:medicaments|vaccins|dispositifs medicaux|"
                           r"lentilles|equipements de diagnostic)"),
    (config.SECTOR_AGRICULTURE, r"(?:fabricant|producteur)s? (?:\w+ )?(?:de |d')(?:brioches|viennoiseries|biscuits|"
                                r"boissons|vins?|rhum|fromages?|gazon)"),
    (config.SECTOR_SPORT, r"salles? (?:de |d')(?:sport|fitness|musculation|escalade)|"
                          r"clubs? (?:\w+ )?de (?:football|rugby|handball|basket|tennis|volley)"),
    (config.SECTOR_HOSPITALITY, rf"(?:restaurant|hotel|camping)s?|(?:chaine|enseigne|reseau|groupe)s? {_ANY}"
                                r"de restauration"),
    (config.SECTOR_SERVICES, rf"(?:groupe|institut|leader|entreprise|societe)s? {_ANY}(?:de |des |d')"
                             r"(?:sondages?|etudes de marche)"),
    (config.SECTOR_SERVICES, rf"(?:entreprise|societe|agence)s? {_ANY}(?:de |la |solutions de )"
                             r"(?:communication digitale|marketing)"),
    (config.SECTOR_CONSTRUCTION, r"bailleurs? social|bailleurs? sociaux|promoteurs? immobiliers?"),
    (config.SECTOR_CONSTRUCTION, rf"(?:entreprise|societe|specialiste)s? {_ANY}(?:dans |de )(?:le |la )?(?:chauffage|plomberie)"),
    (config.SECTOR_RETAIL, rf"(?:enseigne|marque|maison|boutique|magasin|specialiste|entreprise|societe)s? {_ANY}"
                           r"(?:de |d'|des |la vente de |la distribution d')(?:\w+ de )?(?:chaussures|baskets|vetements|pret-a-porter|"
                           r"joaillerie|bijoux|montres|cosmetiques|jouets|meubles|outillage|articles de sport)"),
    (config.SECTOR_TRANSPORT, r"transporteurs?|compagnies? (?:\w+ )?(?:aeriennes?|ferroviaires?|maritimes?)"),
    (config.SECTOR_EDUCATION, r"(?:ecole|universite|lycee|college)s?|(?:centre|organisme)s? (?:\w+ )?de formation"),
    (config.SECTOR_INDUSTRY, r"fabricants?|manufactures?|constructeurs? (?:\w+ )?automobiles?"),
    (config.SECTOR_ADMIN, r"communes? (?:d'environ|de|situee|\w+ de)|communaute (?:de communes|d'agglomeration)"),
)
_TRADE = tuple((sector, re.compile(rf"(?:{_DETERMINER})?{_ADJECTIVES}(?:{pattern})(?!\w)"))
               for sector, pattern in _TRADES)


@dataclass(frozen=True)
class Description:
    """Citation littérale : ``evidence`` contient le nom, ``text`` le métier."""

    text: str
    evidence: str
    substantive: bool

    @property
    def sector(self) -> str:
        """Secteur énoncé par le métier lui-même, sinon ``Inconnu``."""
        folded = " ".join(fold(self.text).split())
        return next((sector for sector, trade in _TRADE if self.substantive and trade.match(folded)),
                    config.SECTOR_UNKNOWN)


def fold(text: str) -> str:
    """Minuscules sans accents, à longueur constante : les positions restent valides."""
    out = []
    for char in text:
        if char in "’‘ʼ":
            out.append("'")
        elif char.isspace():
            out.append(" ")
        else:
            out.append((unicodedata.normalize("NFD", char)[0].lower() or " ")[0])
    return "".join(out)


@lru_cache(maxsize=1024)
def _name_pattern(organisation: str) -> re.Pattern | None:
    tokens = re.findall(r"[a-z0-9]+", fold(organisation))
    if len("".join(tokens)) < 3:
        return None
    article = ""
    if tokens[0] in _ARTICLES and len(tokens) > 1:
        # « Le Point » sans son article est un nom commun ; « W3C » n'en est pas un.
        distinctive = len(tokens) > 2 or bool(re.search(r"\d", tokens[1]))
        article = rf"(?:{tokens[0]}[\W_]{{1,2}}){'?' if distinctive else ''}"
        tokens = tokens[1:]
    else:
        article = r"(?:(?:le|la|les)\s+|l')?"
    prefix = ""
    if tokens[0] in {"groupe", "reseau"} and len(tokens) == 2 and len(tokens[1]) >= 4:
        # « Groupe Proxitel » est présenté par l'article sous le nom « Proxitel ».
        prefix, tokens = rf"(?:{tokens[0]}\s+)?", tokens[1:]
    name = prefix + r"[\W_]{0,3}".join(re.escape(token) for token in tokens)
    site = r"(?:\.(?:com|fr|io|net|org|be|ch|eu))?"
    return re.compile(
        rf"(?<![\w-]){article}(?P<name>{name}){site}(?![\w-])(?:\s*\([^()]{{1,60}}\))?"
        rf"|(?:(?:le|la|les)\s+|l')[^,;:.()]{{5,90}}\s\((?P<acronym>{name})\)"
    )


def _proper_noun(raw: str, organisation: str) -> bool:
    """« macadam » dans la phrase ne désigne pas l'application Macadam."""
    return any(c.isupper() or c.isdigit() for c in raw) or not any(c.isupper() for c in organisation)


def _substantive(folded: str, raw: str, head: re.Match) -> bool:
    if head["specific"]:
        return True
    tail = folded[head.end():]
    for found in _COMPLEMENT.finditer(tail):
        # Un nom propre en complément est un propriétaire ou un client.
        if not raw[head.end() + found.start("object")].isupper():
            return True
    return False


def _close(folded: str, start: int) -> int:
    """Fin de la description commencée à ``start``, bornée et sans mot coupé."""
    head = _NOUN_PHRASE.match(folded, start)
    if head is None:
        return start
    end = _END.search(folded, head.end())
    stop = end.start() if end else len(folded)
    if stop - start > MAX_DESCRIPTION_CHARS:
        stop = folded.rfind(" ", start, start + MAX_DESCRIPTION_CHARS)
    return start + len(folded[start:stop].rstrip(" ,.:"))


def _following(sentence: str, folded: str, name: re.Match) -> Description | None:
    """« Acme, enseigne de… » ou « Acme est un éditeur de… »."""
    link = _LINK.match(folded, name.end())
    if link is None:
        return None
    prefix = folded[:name.start()].rstrip()
    if link["copula"]:
        if not _COPULA_PREFIX.search(prefix):
            return None
    elif _FOREIGN_APPOSITION.search(prefix):
        return None
    head = _NOUN_PHRASE.match(folded, link.end())
    # « Acme, Banque Edel, … » énumère une autre organisation.
    if head is None or sentence[link.end()].isupper():
        return None
    stop = _close(folded, link.end())
    text = folded[link.end():stop]
    if stop < head.end() or _NOT_A_DESCRIPTION.search(text):
        return None
    return Description(sentence[link.end():stop], sentence[name.start():stop],
                       _substantive(folded[:stop], sentence, head))


def _preceding(sentence: str, folded: str, name: re.Match) -> Description | None:
    """« l'hebdomadaire Acme », « la marque de chaussures Acme »."""
    following = sentence[name.end():].lstrip()
    if sentence[name.end():name.end() + 1] == " " and following[:1].isupper():
        return None  # « le média Acme Services » nomme une autre organisation.
    prefix = folded[:name.start()]
    starts = [m for m in re.finditer(r"(?<![\w'-])" + _DETERMINER, prefix) if len(prefix) - m.start() <= 110]
    for candidate in reversed(starts):
        head = _NOUN_PHRASE.match(prefix, candidate.start())
        if head is None or _BROKEN_PREFIX.search(prefix[head.end():]):
            continue
        if _END.search(prefix, head.end()) or _NOT_A_DESCRIPTION.search(prefix, candidate.start()):
            return None
        start = candidate.end()
        if re.search(r"(?:passer pour|nom de)\s*$", prefix[:candidate.start()]):
            return None
        text = sentence[start:name.start()].strip()
        return Description(text, sentence[candidate.start():name.end()].strip(),
                           _substantive(prefix, sentence, head))
    return None


def descriptions(organisation: str, text: str) -> Iterator[Description]:
    """Descriptions littérales de la victime, dans l'ordre de l'article."""
    pattern = _name_pattern(organisation)
    if pattern is None or not text:
        return
    for sentence in re.split(r"(?<=[.!?;])\s+|\n+", text):
        sentence = sentence.strip()
        if not sentence or sentence.endswith("?") or len(sentence) > _MAX_SENTENCE_CHARS:
            continue
        folded = fold(sentence)
        for name in pattern.finditer(folded):
            group = "acronym" if name["acronym"] else "name"
            if not _proper_noun(sentence[name.start(group):name.end(group)], organisation):
                continue
            for found in (_following(sentence, folded, name), _preceding(sentence, folded, name)):
                if found is not None:
                    yield found


def described(organisation: str, text: str) -> Description | None:
    """Première description qui énonce un métier, ou ``None``."""
    return next((found for found in descriptions(organisation, text) if found.substantive), None)


def opens_on_organisation(text: str) -> bool:
    """Le texte s'ouvre sur une nature d'organisation, avec ou sans métier."""
    return bool(_NOUN_PHRASE.match(fold(text)))


def names_trade(text: str) -> bool:
    """Le texte s'ouvre sur un métier : « Fabricant de thermomètres depuis 1870 »."""
    folded = fold(text)
    head = _NOUN_PHRASE.match(folded)
    stop = _close(folded, 0)
    return bool(head and _substantive(folded[:stop], text, head) and not _NOT_A_DESCRIPTION.search(folded[:stop]))


#: Vocabulaire de chacune des deux moitiés de la rubrique « Télécom & Médias ».
_PRESS = re.compile(
    r"\b(?:presse|magazines?|hebdomadaires?|quotidiens? (?:national|regional|francais|belge|suisse|gratuit)|"
    r"mensuels?|medias?|journal|journaux|revues?|lecteurs|lectrices|redaction|radio|chaines? de television)\b"
)
_TELECOM = re.compile(
    r"\b(?:operateurs?|telephonie|telephoniques?|telecoms?|telecommunications?|fournisseurs? (?:\w+ )?d'acces|"
    r"abonnements? internet|forfaits?|cartes? sim)\b"
)
#: Le bandeau de l'article répète la rubrique : il ne peut pas la départager.
_BANNER = re.compile(r"\bsecteur\b[\s:]*telecom & medias|^organisation\b")


def press_or_telecom(organisation: str, text: str) -> tuple[str, str]:
    """Départage la rubrique composite par les phrases qui nomment la victime.

    La source a déjà restreint le choix à deux secteurs. Seul un vocabulaire
    sans mélange tranche ; dans tous les autres cas la rubrique reste ambiguë.
    """
    tokens = [token for token in re.findall(r"[a-z0-9]+", fold(organisation)) if token not in _ARTICLES]
    if not tokens:
        return config.SECTOR_UNKNOWN, ""
    name = re.compile(r"(?<!\w)" + r"[\W_]{1,3}".join(re.escape(t.rstrip("s") or t) + "s?" for t in tokens) + r"(?!\w)")
    found: dict[str, str] = {}
    for sentence in re.split(r"(?<=[.!?;])\s+|\n+", text):
        folded = fold(sentence)
        if not name.search(folded) or _BANNER.search(folded):
            continue
        folded = name.sub(" ", folded)
        for sector, vocabulary in ((config.SECTOR_CULTURE, _PRESS), (config.SECTOR_TECH, _TELECOM)):
            if vocabulary.search(folded):
                found.setdefault(sector, sentence.strip()[:300])
    return next(iter(found.items())) if len(found) == 1 else (config.SECTOR_UNKNOWN, "")


def expanded_name(organisation: str, text: str) -> str:
    """Forme développée d'un sigle, donnée par l'article : « l'Agence… (ANTAI) »."""
    name = organisation.strip()
    if not re.fullmatch(r"[A-ZÉÈ][A-ZÉÈ0-9&.-]{2,9}(?: \d{1,3})?", name):
        return ""
    match = re.search(r"\b([A-ZÉÈ][\w’'-]+(?:\s+[\w’'-]+){1,11})\s*\(" + re.escape(name) + r"\)", text)
    return re.sub(r"^(?:Le|La|Les)\s+|^L[’']", "", match.group(1)) if match else ""
