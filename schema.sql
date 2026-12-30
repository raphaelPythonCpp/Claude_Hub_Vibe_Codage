CREATE TABLE IF NOT EXISTS reglages (
  site TEXT NOT NULL,
  niveau TEXT NOT NULL,
  contenu TEXT NOT NULL,
  visible INTEGER NOT NULL,
  maj INTEGER NOT NULL,
  PRIMARY KEY (site, niveau, contenu)
);
CREATE TABLE IF NOT EXISTS essais (
  cle TEXT PRIMARY KEY,
  n INTEGER NOT NULL,
  debut INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS essais_debut ON essais(debut);
