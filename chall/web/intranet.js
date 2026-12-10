/* Intranet Compta&Co : fonctions communes. */
var EN = /en/.test(location.hash);
var TX = {
  h: ['Connexion', 'Sign in'], p: ['Espace réservé aux employés.', 'Employees only.'],
  u: ['Identifiant', 'Username'], pw: ['Mot de passe', 'Password'], go: ['Se connecter', 'Sign in'],
  it: ['Support IT : poste 4012', 'IT support: ext. 4012'],
  bad: ['Identifiant ou mot de passe incorrect.', 'Wrong username or password.'],
  hello: ['Bonjour', 'Hello'], role: ['Rôle', 'Role'], out: ['Se déconnecter', 'Sign out'],
  inv: ['Factures du mois', 'Invoices this month'], late: ['Retards de paiement', 'Late payments'],
  adm: ['Zone administrateur', 'Admin area'],
  deny: ['Accès refusé : cette zone est réservée au rôle « admin ».', 'Access denied: this area is for the "admin" role only.'],
  grant: ['Bienvenue, administrateur. Voici le coffre :', 'Welcome, administrator. Here is the vault:'],
  nos: ['Session absente ou invalide.', 'Missing or invalid session.'], back: ['Retour à la connexion', 'Back to sign in']
};
function T(k) { return TX[k] ? TX[k][EN ? 1 : 0] : k; }
document.addEventListener('DOMContentLoaded', function () {
  document.documentElement.lang = EN ? 'en' : 'fr';
  document.querySelectorAll('[data-t]').forEach(function (el) { el.textContent = T(el.dataset.t); });
});
var PATH = location.pathname.replace(/[^/]*$/, '');
function setSession(o) {
  document.cookie = 'session=' + btoa(JSON.stringify(o)) + '; path=' + PATH + '; SameSite=Lax';
}
function getSession() {
  var m = document.cookie.match(/(?:^|;\s*)session=([^;]+)/);
  if (!m) return null;
  try { return JSON.parse(atob(decodeURIComponent(m[1]))); } catch (e) { return null; }
}
