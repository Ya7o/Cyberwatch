"""Fiches sans victime nommée : comptées à part, jamais retirées du total."""
import pytest

from cyberwatch import config
from cyberwatch.model import Incident
from cyberwatch.victim_identity import unidentifiable, unknown_without_victim


@pytest.mark.parametrize("name", [
    "Company #155", "Unknown France", "Une filiale de Flowbird", "Cartes-cadeaux", "Franc-maçonnerie",
    "2 milliards d’identifiants exposés", "Courir, Adidas, H&M, Primark, Aldi", "",
])
def test_les_fiches_sans_organisation_unique(name):
    assert unidentifiable(name)


@pytest.mark.parametrize("name", [
    "Nature et Découvertes", "Jacquie et Michel", "1Password", "123 Magnet", "60 Millions de consommateurs",
    "Selvi & Cie", "Le Five et 4PADEL", "Bonjour la fuite", "Unknown Worlds Entertainment", "MSI",
])
def test_un_nom_d_organisation_reste_un_nom(name):
    assert not unidentifiable(name)


def test_deux_noms_ne_sont_deux_victimes_que_sur_preuve():
    assert not unidentifiable("Gucci et Prada")
    assert unidentifiable("Gucci et Prada", "https://exemple.fr/gucci-et-prada-vises-par-une-attaque/")
    assert unidentifiable("Intermarché et Super U", known={"intermarche"})


def test_seuls_les_secteurs_inconnus_sont_comptes():
    rows = [Incident(Organisation="Company #155", Secteur=config.SECTOR_UNKNOWN),
            Incident(Organisation="Company #265", Secteur=config.SECTOR_RETAIL),
            Incident(Organisation="Rolex", Secteur=config.SECTOR_UNKNOWN)]
    assert unknown_without_victim(rows) == 1
