// NEXUS Resource Manager - single file, C++11, no external libraries.
// Code::Blocks: File > New > Empty file, paste, then Build and Run (F9).
#include <bits/stdc++.h>
#ifdef _WIN32
#include <conio.h>
#else
#include <termios.h>
#include <unistd.h>
#endif
using namespace std;
typedef unsigned int u32;

// ---------- SHA-256 ----------
static const u32 K[64]={0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define R(x,n) (((x)>>(n))|((x)<<(32-(n))))
string sha256(const string& m){
    u32 h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    string s=m; unsigned long long bits=(unsigned long long)m.size()*8;
    s+=(char)0x80; while(s.size()%64!=56) s+=(char)0;
    for(int i=7;i>=0;i--) s+=(char)((bits>>(i*8))&0xff);
    for(size_t o=0;o<s.size();o+=64){
        u32 w[64];
        for(int i=0;i<16;i++) w[i]=((u32)(unsigned char)s[o+i*4]<<24)|((u32)(unsigned char)s[o+i*4+1]<<16)|((u32)(unsigned char)s[o+i*4+2]<<8)|(u32)(unsigned char)s[o+i*4+3];
        for(int i=16;i<64;i++){u32 a=R(w[i-15],7)^R(w[i-15],18)^(w[i-15]>>3),b=R(w[i-2],17)^R(w[i-2],19)^(w[i-2]>>10);w[i]=w[i-16]+a+w[i-7]+b;}
        u32 v[8];memcpy(v,h,32);
        for(int i=0;i<64;i++){
            u32 t1=v[7]+(R(v[4],6)^R(v[4],11)^R(v[4],25))+((v[4]&v[5])^(~v[4]&v[6]))+K[i]+w[i];
            u32 t2=(R(v[0],2)^R(v[0],13)^R(v[0],22))+((v[0]&v[1])^(v[0]&v[2])^(v[1]&v[2]));
            v[7]=v[6];v[6]=v[5];v[5]=v[4];v[4]=v[3]+t1;v[3]=v[2];v[2]=v[1];v[1]=v[0];v[0]=t1+t2;
        }
        for(int i=0;i<8;i++) h[i]+=v[i];
    }
    string out; for(int i=0;i<8;i++) for(int j=3;j>=0;j--) out+=(char)((h[i]>>(j*8))&0xff);
    return out;
}
string hex(const string& s){static const char*d="0123456789abcdef";string r;for(unsigned char c:s){r+=d[c>>4];r+=d[c&15];}return r;}

// ---------- Security helpers ----------
string makeSalt(){ // mixes OS randomness with time (older MinGW random_device can be weak)
    random_device rd; mt19937_64 g(((unsigned long long)rd()<<32)^rd()^chrono::high_resolution_clock::now().time_since_epoch().count());
    string s; for(int i=0;i<16;i++) s+=(char)(g()&0xff); return hex(s);
}
string hashPw(const string& pw,const string& salt){ // salted + 20000 rounds (slows brute force)
    string h=sha256(salt+pw); for(int i=0;i<20000;i++) h=sha256(h+salt+pw); return hex(h);
}
bool safeEq(const string& a,const string& b){ // constant-time compare
    if(a.size()!=b.size()) return false; unsigned char d=0;
    for(size_t i=0;i<a.size();i++) d|=a[i]^b[i]; return d==0;
}
bool strongPw(const string& p){
    bool u=0,l=0,d=0,s=0; for(unsigned char c:p){u|=isupper(c);l|=islower(c);d|=isdigit(c);s|=!isalnum(c);}
    return p.size()>=10&&u&&l&&d&&s;
}
bool validName(const string& n){ if(n.size()<3||n.size()>20) return false; for(unsigned char c:n) if(!isalnum(c)&&c!='_') return false; return true; }
string readPw(){
    string p;
#ifdef _WIN32
    int c; while((c=_getch())!='\r'&&c!='\n'){ if(c==8){ if(!p.empty()){p.pop_back();cout<<"\b \b";} } else if(c>=32&&c<127&&p.size()<64){p+=(char)c;cout<<'*';} }
#else
    termios o,n; tcgetattr(STDIN_FILENO,&o); n=o; n.c_lflag&=~ECHO; tcsetattr(STDIN_FILENO,TCSANOW,&n);
    getline(cin,p); tcsetattr(STDIN_FILENO,TCSANOW,&o);
#endif
    cout<<"\n"; return p;
}

// ---------- Data model ----------
struct Res{string name,type;double qty;};
struct Cust{string name; vector<string> qs; vector<string> ans;};
struct Dataset{string from,name,scope; vector<double> v;};
struct Msg{string from,to,text;};
struct User{string salt,hash;};
map<string,User> users; map<string,vector<Res>> store; map<string,set<string>> groups; // group -> members
vector<Dataset> inbox; vector<Dataset> sent; vector<Msg> msgs; map<string,vector<Cust>> custs;
map<string,vector<string>> types; map<string,string> theme;
const string UF="users.db";

// ---------- UI helpers ----------
string C(const string& u){ return "\033["+(theme.count(u)?theme[u]:string("36"))+"m"; }
const string X="\033[0m";
string ask(const string& p){ cout<<p; string s; getline(cin,s); return s; }
double num(const string& p){ while(true){ string s=ask(p); try{ size_t i; double d=stod(s,&i); if(i==s.size()&&isfinite(d)&&d>=0) return d; }catch(...){} cout<<"  Enter a valid non-negative number.\n"; } }
void banner(const string& u,const string& t){ cout<<"\n"<<C(u)<<"+=== "<<t<<" ==="<<X<<"\n"; }
void saveUsers(){ ofstream f(UF.c_str()); for(auto&p:users) f<<p.first<<" "<<p.second.salt<<" "<<p.second.hash<<"\n"; }
void loadUsers(){ ifstream f(UF.c_str()); string n; User x; while(f>>n>>x.salt>>x.hash) users[n]=x; }
void saveRes(const string& u){ ofstream f((u+".res").c_str()); for(auto&r:store[u]) f<<r.name<<"|"<<r.type<<"|"<<r.qty<<"\n"; }
void loadRes(const string& u){ ifstream f((u+".res").c_str()); string l; store[u].clear();
    while(getline(f,l)){ stringstream ss(l); string a,b,c; if(getline(ss,a,'|')&&getline(ss,b,'|')&&getline(ss,c)) try{store[u].push_back({a,b,stod(c)});}catch(...){} } }
void stats(const vector<double>& v){
    if(v.empty()){cout<<"  No data.\n";return;}
    double s=accumulate(v.begin(),v.end(),0.0),m=s/v.size(),q=0; for(double x:v) q+=(x-m)*(x-m);
    cout<<fixed<<setprecision(2)<<"  Count "<<v.size()<<" | Sum "<<s<<" | Mean "<<m<<" | Min "<<*min_element(v.begin(),v.end())
        <<" | Max "<<*max_element(v.begin(),v.end())<<" | StdDev "<<sqrt(q/v.size())<<"\n";
}

// ---------- Dashboard windows ----------
void graph(const string& u){ banner(u,"1. RESOURCE GRAPH"); auto&r=store[u]; if(r.empty()){cout<<"  Nothing yet.\n";return;}
    double mx=0; for(auto&x:r) mx=max(mx,x.qty); if(mx<=0) mx=1;
    for(auto&x:r){ cout<<"  "<<left<<setw(14)<<x.name.substr(0,13)<<C(u)<<string((int)(x.qty/mx*30),'#')<<X<<" "<<x.qty<<"\n"; } }
void entry(const string& u){ banner(u,"2. DATA ENTRY"); string n=ask("  Resource name: ");
    if(n.empty()||n.size()>30||n.find('|')!=string::npos){cout<<"  Invalid name.\n";return;}
    cout<<"  Types: "; for(auto&t:types[u]) cout<<t<<" "; cout<<"\n"; string t=ask("  Type: ");
    if(find(types[u].begin(),types[u].end(),t)==types[u].end()){cout<<"  Unknown type (add it in window 8).\n";return;}
    store[u].push_back({n,t,num("  Quantity: ")}); saveRes(u); cout<<"  Saved.\n"; }
void analysis(const string& u){ banner(u,"3. DATA ANALYSIS"); vector<double> v; map<string,double> bt;
    for(auto&r:store[u]){v.push_back(r.qty);bt[r.type]+=r.qty;} stats(v); for(auto&p:bt) cout<<"  "<<p.first<<": "<<p.second<<"\n"; }
void collab(const string& u){ banner(u,"4. COLLABORATION");
    cout<<"  a) create group  b) join group  c) send dataset  d) read received\n"; string c=ask("  > ");
    if(c=="a"){ string g=ask("  Group name: "); if(validName(g)){groups[g].insert(u);cout<<"  Created.\n";} else cout<<"  Invalid.\n"; }
    else if(c=="b"){ string g=ask("  Group name: "); if(groups.count(g)){groups[g].insert(u);cout<<"  Joined.\n";} else cout<<"  No such group.\n"; }
    else if(c=="c"){ string g=ask("  Target group: "); if(!groups.count(g)||!groups[g].count(u)){cout<<"  You must be a member.\n";return;}
        string sc=ask("  Scope (local/wide): "); if(sc!="local"&&sc!="wide") sc="local";
        Dataset d{u,ask("  Dataset name: "),sc,{}}; for(auto&r:store[u]) d.v.push_back(r.qty);
        for(auto&m:groups[g]) if(m!=u){ Dataset c2=d; c2.scope=sc+":"+g+":"+m; inbox.push_back(c2);} sent.push_back(d); cout<<"  Sent "<<d.v.size()<<" values.\n"; }
    else if(c=="d"){ for(auto&d:inbox){ size_t p=d.scope.rfind(':'); if(p!=string::npos&&d.scope.substr(p+1)==u){ cout<<"  "<<d.name<<" from "<<d.from<<" ["<<d.scope<<"]\n"; stats(d.v);} } } }
void docs(const string& u){ banner(u,"5. ANALYZED DOCUMENTS"); ofstream f((u+"_report.txt").c_str());
    f<<"Resource report for "<<u<<"\n"; double t=0; for(auto&r:store[u]){f<<r.name<<" ("<<r.type<<"): "<<r.qty<<"\n";t+=r.qty;} f<<"TOTAL: "<<t<<"\n";
    cout<<"  Report written to "<<u<<"_report.txt\n"; }
void contact(const string& u){ banner(u,"6. CONTACT MANAGERS"); cout<<"  a) send  b) inbox\n"; string c=ask("  > ");
    if(c=="a"){ string to=ask("  To: "); if(!users.count(to)){cout<<"  No such user.\n";return;} string t=ask("  Message: "); if(t.size()>300) t.resize(300); msgs.push_back({u,to,t}); cout<<"  Sent.\n"; }
    else for(auto&m:msgs) if(m.to==u) cout<<"  "<<m.from<<": "<<m.text<<"\n"; }
void manage(const string& u){ banner(u,"7. MANAGE RESOURCES"); auto&r=store[u]; for(size_t i=0;i<r.size();i++) cout<<"  "<<i+1<<") "<<r[i].name<<" ("<<r[i].type<<") "<<r[i].qty<<"\n";
    string c=ask("  [e]dit qty / [d]elete / enter to skip: "); if(c!="e"&&c!="d") return; int i=atoi(ask("  Number: ").c_str())-1;
    if(i<0||i>=(int)r.size()){cout<<"  Invalid.\n";return;} if(c=="d") r.erase(r.begin()+i); else r[i].qty=num("  New qty: "); saveRes(u); cout<<"  Done.\n"; }
void typesWin(const string& u){ banner(u,"8. RESOURCE ENTRY TYPES"); for(auto&t:types[u]) cout<<"  - "<<t<<"\n";
    string t=ask("  New type (enter to skip): "); if(validName(t)) types[u].push_back(t); }
void customers(const string& u){ banner(u,"CUSTOMERS"); auto&c=custs[u]; cout<<"  a) add customer  b) log question/analytics request  c) answer  d) list\n"; string o=ask("  > ");
    if(o=="a"){ string n=ask("  Name: "); if(n.size()>=2&&n.size()<=40) c.push_back({n,{},{}}); }
    else if(o=="b"||o=="c"){ string n=ask("  Customer: "); for(auto&x:c) if(x.name==n){
        if(o=="b") x.qs.push_back(ask("  Question: ")); else for(size_t i=x.ans.size();i<x.qs.size();i++){ cout<<"  Q: "<<x.qs[i]<<"\n"; x.ans.push_back(ask("  Answer: ")); } return; } cout<<"  Not found.\n"; }
    else for(auto&x:c) cout<<"  "<<x.name<<" - "<<x.qs.size()<<" requests, "<<x.qs.size()-x.ans.size()<<" open\n"; }
void custom(const string& u){ banner(u,"CUSTOMIZE"); cout<<"  Colors: 31 red 32 green 33 yellow 35 magenta 36 cyan 94 blue\n"; string c=ask("  Code: "); if(c=="31"||c=="32"||c=="33"||c=="35"||c=="36"||c=="94") theme[u]=c; }

void dashboard(const string& u){
    if(types[u].empty()) types[u]={"Material","Equipment","People","Budget"};
    loadRes(u);
    while(true){ cout<<C(u)<<"\n=== NEXUS DASHBOARD :: "<<u<<" ===\n"<<X
        <<" 1 Graph  2 Data entry  3 Analysis  4 Collaboration\n 5 Documents  6 Contact  7 Manage  8 Entry types\n 9 Customers  10 Customize  0 Logout\n";
        int c=atoi(ask(" > ").c_str());
        switch(c){case 1:graph(u);break;case 2:entry(u);break;case 3:analysis(u);break;case 4:collab(u);break;case 5:docs(u);break;
        case 6:contact(u);break;case 7:manage(u);break;case 8:typesWin(u);break;case 9:customers(u);break;case 10:custom(u);break;case 0:return;default:cout<<" Unknown option.\n";} }
}

// ---------- Login / registration ----------
void registerUser(){
    string n=ask("Username (3-20 letters/digits/_): "); if(!validName(n)||users.count(n)){cout<<"Invalid or taken.\n";return;}
    cout<<"Password (10+ chars, upper, lower, digit, symbol): "; string p=readPw();
    if(!strongPw(p)){cout<<"Password too weak.\n";return;}
    cout<<"Confirm: "; if(p!=readPw()){cout<<"Mismatch.\n";return;}
    User x; x.salt=makeSalt(); x.hash=hashPw(p,x.salt); users[n]=x; saveUsers(); cout<<"Account created.\n";
}
void login(){
    static int fails=0; if(fails>=3){cout<<"Locked: too many attempts. Restart the program.\n";return;}
    string n=ask("Username: "); cout<<"Password: "; string p=readPw();
    User d; d.salt="0000000000000000"; d.hash=string(64,'0'); auto it=users.find(n); bool ok=it!=users.end(); if(ok) d=it->second;
    bool match=safeEq(hashPw(p,d.salt),d.hash)&&ok; // hash always computed: no timing leak on unknown users
    if(match){fails=0;dashboard(n);} else {fails++;cout<<"Invalid credentials ("<<3-fails<<" tries left).\n";}
}
int main(){
    system(""); loadUsers();
    while(true){ cout<<"\n*** NEXUS RESOURCE MANAGER ***\n1 Login\n2 Create account\n0 Exit\n"; string c=ask("> ");
        if(c=="1") login(); else if(c=="2") registerUser(); else if(c=="0") break; }
    return 0;
}
