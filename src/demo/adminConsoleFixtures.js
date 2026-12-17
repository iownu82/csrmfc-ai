/**
 * CSRMFC AI — Admin Console DEMO fixtures (sales demo / dev only)
 *
 * Fictional organizations, user accounts and audit-log rows for demos.
 * NOT real tenants, users or audit records.
 *
 * Production builds alias this module to adminConsoleFixtures.stub.js
 * (vite.config.js); deploy-frontend greps dist/ to enforce it.
 */

export const DEMO_ORGS=[
  {id:'o1',name:'Example Mission Program',slug:'example-mission',type:'dod_program',status:'active',
   created:'2026-03-01',members:4,issm:'j.smith@prime.example',isso:'j.doe@prime.example'},
  {id:'o2',name:'Raytheon AMRAAM',slug:'raytheon-amraam',type:'prime_contractor',status:'active',
   created:'2026-03-15',members:2,issm:'r.jones@raytheon.mil',isso:'—'},
  {id:'o3',name:'AcmeDef LLC',slug:'acmedef-cmmc',type:'cmmc_sb',status:'bootstrap',
   created:'2026-04-01',members:0,issm:'—',isso:'—'},
];
export const DEMO_USERS=[
  {id:'u1',name:'Fredrick Ballard',email:'admin@ballardis3.com',org:'Ballard IS3',
   role:'issm',status:'active',last_login:'2026-04-06',cyber:'2027-01-15',mfa:true,
   locked:false,locked_reason:''},
  {id:'u2',name:'John Smith',email:'j.smith@prime.example',org:'Example Mission Program',
   role:'issm',status:'active',last_login:'2026-04-05',cyber:'2026-11-20',mfa:true,
   locked:false,locked_reason:''},
  {id:'u3',name:'Jane Doe',email:'j.doe@prime.example',org:'Example Mission Program',
   role:'isso',status:'active',last_login:'2026-04-04',cyber:'2026-12-10',mfa:true,
   locked:false,locked_reason:''},
  {id:'u4',name:'Bob Wilson',email:'b.wilson@raytheon.mil',org:'Raytheon AMRAAM',
   role:'issm',status:'locked',last_login:'2026-04-03',cyber:'2026-09-01',mfa:true,
   locked:true,locked_reason:'3 failed login attempts (AC-7)'},
];
export const DEMO_AUDIT=[
  {id:1,ts:'2026-04-06 14:32',actor:'admin@ballardis3.com',role:'issm',org:'Ballard IS3',
   action:'LOGIN_SUCCESS',ip:'192.168.1.100'},
  {id:2,ts:'2026-04-06 14:28',actor:'b.wilson@raytheon.mil',role:'issm',org:'Raytheon AMRAAM',
   action:'LOGIN_FAIL',ip:'10.5.2.88'},
  {id:3,ts:'2026-04-06 14:29',actor:'SYSTEM',role:'system',org:'Raytheon AMRAAM',
   action:'ACCOUNT_LOCKED',ip:'10.5.2.88'},
  {id:4,ts:'2026-04-06 13:15',actor:'j.smith@prime.example',role:'issm',org:'Example Mission Program',
   action:'CERT_UPLOADED',ip:'10.1.5.4'},
  {id:5,ts:'2026-04-05 16:45',actor:'admin@ballardis3.com',role:'issm',org:'Ballard IS3',
   action:'ORG_CREATED',ip:'192.168.1.100'},
];
