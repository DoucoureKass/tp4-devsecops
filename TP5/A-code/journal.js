// Journal structuré : une ligne JSON par événement, mêmes champs que journal-incident.jsonl.
// JSON.stringify échappe les retours à la ligne : une valeur saisie ne peut pas créer de fausse ligne.
export function creerJournal(ecrire = (ligne) => process.stdout.write(`${ligne}\n`), horloge = () => new Date()) {
  const ecrireEvenement = (niveau, evenement, champs = {}) => {
    const entree = { ts: horloge().toISOString(), niveau, evenement, ...champs };
    ecrire(JSON.stringify(entree));
    return entree;
  };
  return {
    info: (evenement, champs) => ecrireEvenement('Information', evenement, champs),
    avertissement: (evenement, champs) => ecrireEvenement('Avertissement', evenement, champs),
    erreur: (evenement, champs) => ecrireEvenement('Erreur', evenement, champs),
  };
}
