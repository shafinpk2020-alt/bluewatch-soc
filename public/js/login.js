import { requestJson } from './api.js';
import { setCsrf } from './store.js';

const form=document.getElementById('loginForm'),button=form.querySelector('button[type="submit"]'),errorBox=document.getElementById('loginError');
async function initialize() {
  try {const data=await requestJson('/api/auth/csrf');setCsrf(data.csrfToken);document.querySelector('meta[name="csrf-token"]').content=data.csrfToken;button.disabled=false;}
  catch {showError('Could not connect to BlueWatch. Start the Node.js server and try again.');}
}
function showError(message){errorBox.textContent=message;errorBox.hidden=false;}
form.addEventListener('submit',async(event)=>{event.preventDefault();errorBox.hidden=true;button.disabled=true;const values=new FormData(form);try{const {postJson}=await import('./api.js');await postJson('/api/auth/login',{username:values.get('username'),password:values.get('password')});window.location.assign('/');}catch(error){showError(error.message);button.disabled=false;}});
initialize();
