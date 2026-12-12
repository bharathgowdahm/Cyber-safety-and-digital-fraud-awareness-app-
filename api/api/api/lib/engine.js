"use strict";
// Rule-based scam detection engine (shared by the API)
const R=[
[/urgent|immediately|within \d+ ?(hours?|hrs?|minutes?|mins?)|last chance|expires? (today|soon)|act now|final notice|today itself/i,15,"Creates urgency or panic"],
[/\b(otp|cvv|upi ?pin|pin|password|card number)\b[^.]*\b(share|send|enter|provide|verify|reply)\b|\b(share|send|enter|provide|verify|reply)\b[^.]*\b(otp|cvv|upi ?pin|pin|password|card number)\b/i,30,"Asks for an OTP, PIN or secret details. No real bank does this"],
[/kyc|(account|sim|card)[^.]{0,20}(blocked|suspended|closed|deactivated|frozen)|update[^.]{0,12}(pan|aadhaar|details)/i,20,"Threatens to block your account or SIM, a fake KYC pattern"],
[/lottery|you(’|')?ve won|you have won|winner|lucky draw|claim (your )?(prize|reward)|crore|lakh/i,25,"Too-good-to-be-true prize or reward"],
[/customs|parcel|courier|fedex|narcotic|cbi\b|police|arrest|warrant|trai\b|money laundering/i,25,"Pretends to be an authority, as in digital arrest or parcel scams"],
[/guaranteed|double your|daily profit|\d+% (return|profit)|crypto|forex|trading tip|earn[^.]{0,25}(per day|daily)|work from home/i,20,"Promises guaranteed or unrealistic earnings"],
[/\.apk\b|anydesk|teamviewer|quicksupport|screen ?shar|install (this|the) app/i,25,"Asks you to install an app or share your screen"],
[/collect request|request money|scan (this |the )?qr|accept (the )?request|pin to receive/i,25,"UPI trick: you never enter a PIN to receive money"],
[/registration fee|processing fee|security deposit|pay[^.]{0,25}to (release|claim|get)|advance (fee|payment)/i,20,"Asks for an advance fee"],
[/gift ?card|google play card|bitcoin|usdt|wire transfer/i,15,"Asks for payment in hard-to-trace ways"]];
const URLRE=/(?:https?:\/\/|www\.)[^\s]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|in|net|org|xyz|top|tk|ml|ga|cf|gq|cc|club|online|site|link|click|info|co|app|vip|icu|live)\b[^\s]*/gi;

function analyze(t){
  let sc=0;const rs=new Set();
  R.forEach(([re,p,m])=>{if(re.test(t)){sc+=p;rs.add(m)}});
  (t.match(URLRE)||[]).forEach(u=>{
    const h=u.replace(/^https?:\/\//i,"").split(/[\/?#]/)[0].toLowerCase();
    const add=(p,m)=>{if(!rs.has(m)){sc+=p;rs.add(m)}};
    if(/^https?:\/\/(?!.*:\/\/)/i.test(u)&&/^http:\/\//i.test(u))add(10,"Link uses plain http, not secure https");
    if(/(^|\/\/)(bit\.ly|tinyurl|t\.co|goo\.gl|cutt\.ly|rb\.gy|is\.gd|shorturl)/i.test(u)||/^(bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd)/.test(h))add(15,"Shortened link hides the real website");
    if(/\.(xyz|top|tk|ml|ga|cf|gq|icu|click|link|vip|club|site|live)$/.test(h))add(20,"Link ends in a domain type often used by scammers");
    if(/^\d{1,3}(\.\d{1,3}){3}/.test(h))add(25,"Link uses a number address instead of a real name");
    if(/@/.test(h)||/@/.test(u.split("/")[2]||""))add(20,"Link contains an @ sign to hide the real destination");
    if(/(sbi|hdfc|icici|axis|paytm|phonepe|gpay|irctc|amazon|flipkart|aadhaar|incometax|epfo)/.test(h)&&/-/.test(h))add(25,"Website name copies a trusted brand with extra words or dashes");
  });
  return{sc:Math.min(100,sc),rs:[...rs]};
}
const ADV={high:"Do not reply, tap links or share any code. Block the sender and report it at 1930 or cybercrime.gov.in.",medium:"Verify through the official app, website or a number you already trust before you do anything.",low:"This check cannot catch everything. If something still feels off, confirm through official channels."};
const level=sc=>sc>=50?"high":sc>=20?"medium":"low";
module.exports={analyze,ADV,level};
