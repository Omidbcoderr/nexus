// NEXUS backend: HTTP + JSON API on http://127.0.0.1:8080 (local only).
// Data persists in users.db, <user>.res and nexus.data (same folder).
// Keep main.cpp, server.cpp and index.html in ONE folder. Build ONLY server.cpp
// (it includes main.cpp for the hashing, validation and data model).
// Code::Blocks on Windows: Project > Build options > Linker settings > add -lws2_32
#ifdef _WIN32
#include <winsock2.h>
typedef int socklen_t;
#define CLOSESOCK closesocket
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#define CLOSESOCK close
#endif
#define main console_main
#include "main.cpp"
#undef main

map<string,pair<string,time_t> > sess;      // token -> (user, expiry)
string adminName;                           // first account ever created (stored in admin.cfg)
map<string,pair<int,time_t> > lockout;      // username -> (failures, locked-until)

string jesc(const string& s){ string o; for(size_t i=0;i<s.size();i++){ unsigned char c=s[i];
    if(c=='"'||c=='\\'){o+='\\';o+=(char)c;} else if(c<32){char b[8];sprintf(b,"\\u%04x",c);o+=b;} else o+=(char)c;} return o; }
string urldec(const string& s){ string o; for(size_t i=0;i<s.size();i++){
    if(s[i]=='%'&&i+2<s.size()){o+=(char)strtol(s.substr(i+1,2).c_str(),0,16);i+=2;} else if(s[i]=='+')o+=' '; else o+=s[i];} return o; }
map<string,string> parseForm(const string& b){ map<string,string> m; stringstream ss(b); string kv;
    while(getline(ss,kv,'&')){ size_t e=kv.find('='); if(e!=string::npos) m[urldec(kv.substr(0,e))]=urldec(kv.substr(e+1)); } return m; }
bool cleanText(const string& s,size_t mx){ if(s.empty()||s.size()>mx) return false; for(size_t i=0;i<s.size();i++) if((unsigned char)s[i]<32||s[i]=='|') return false; return true; }

string stateJson(const string& u){
    ostringstream o; o<<"{\"user\":\""<<jesc(u)<<"\",\"res\":["; vector<Res>& r=store[u];
    for(size_t i=0;i<r.size();i++) o<<(i?",":"")<<"{\"n\":\""<<jesc(r[i].name)<<"\",\"t\":\""<<jesc(r[i].type)<<"\",\"q\":"<<r[i].qty<<"}";
    o<<"],\"types\":["; for(size_t i=0;i<types[u].size();i++) o<<(i?",":"")<<"\""<<jesc(types[u][i])<<"\"";
    o<<"],\"groups\":["; bool f=true;
    for(map<string,set<string> >::iterator g=groups.begin();g!=groups.end();++g) if(g->second.count(u)){
        o<<(f?"":",")<<"{\"name\":\""<<jesc(g->first)<<"\",\"members\":["; f=false; bool f2=true;
        for(set<string>::iterator m=g->second.begin();m!=g->second.end();++m){o<<(f2?"":",")<<"\""<<jesc(*m)<<"\"";f2=false;} o<<"]}"; }
    o<<"],\"inbox\":["; f=true;
    for(size_t i=0;i<inbox.size();i++){ const Dataset& d=inbox[i]; size_t p2=d.scope.rfind(':'); if(p2==string::npos||d.scope.substr(p2+1)!=u) continue;
        size_t p1=d.scope.find(':'); o<<(f?"":",")<<"{\"from\":\""<<jesc(d.from)<<"\",\"name\":\""<<jesc(d.name)<<"\",\"scope\":\""<<d.scope.substr(0,p1)
          <<"\",\"group\":\""<<jesc(d.scope.substr(p1+1,p2-p1-1))<<"\",\"v\":["; f=false;
        for(size_t k=0;k<d.v.size();k++) o<<(k?",":"")<<d.v[k]; o<<"]}"; }
    o<<"],\"msgs\":["; f=true;
    for(size_t i=0;i<msgs.size();i++) if(msgs[i].to==u||msgs[i].from==u){ o<<(f?"":",")<<"{\"from\":\""<<jesc(msgs[i].from)<<"\",\"to\":\""<<jesc(msgs[i].to)<<"\",\"text\":\""<<jesc(msgs[i].text)<<"\"}"; f=false; }
    o<<"],\"cust\":["; vector<Cust>& cs=custs[u];
    for(size_t i=0;i<cs.size();i++){ o<<(i?",":"")<<"{\"name\":\""<<jesc(cs[i].name)<<"\",\"qs\":[";
        for(size_t k=0;k<cs[i].qs.size();k++) o<<(k?",":"")<<"{\"q\":\""<<jesc(cs[i].qs[k])<<"\",\"a\":\""<<(k<cs[i].ans.size()?jesc(cs[i].ans[k]):"")<<"\"}"; o<<"]}"; }
    o<<"]}"; return o.str();
}

// ---------- Persistence: everything except resources/users goes to nexus.data ----------
// User text can never contain tabs or newlines (cleanText rejects control chars), so TAB-separated lines are safe.
const string DF="nexus.data";
vector<string> splitTab(const string& s){ vector<string> o; string c; for(size_t i=0;i<s.size();i++){ if(s[i]=='\t'){o.push_back(c);c.clear();} else c+=s[i]; } o.push_back(c); return o; }
void saveAll(){
    ofstream f((DF+".tmp").c_str()); if(!f) return; f<<setprecision(17);
    for(map<string,set<string> >::iterator g=groups.begin();g!=groups.end();++g) for(set<string>::iterator m=g->second.begin();m!=g->second.end();++m) f<<"G\t"<<g->first<<"\t"<<*m<<"\n";
    for(map<string,vector<string> >::iterator t=types.begin();t!=types.end();++t) for(size_t i=0;i<t->second.size();i++) f<<"T\t"<<t->first<<"\t"<<t->second[i]<<"\n";
    for(size_t i=0;i<inbox.size();i++){ f<<"D\t"<<inbox[i].from<<"\t"<<inbox[i].name<<"\t"<<inbox[i].scope<<"\t";
        for(size_t k=0;k<inbox[i].v.size();k++) f<<(k?",":"")<<inbox[i].v[k]; f<<"\n"; }
    for(size_t i=0;i<msgs.size();i++) f<<"M\t"<<msgs[i].from<<"\t"<<msgs[i].to<<"\t"<<msgs[i].text<<"\n";
    for(map<string,vector<Cust> >::iterator c=custs.begin();c!=custs.end();++c) for(size_t i=0;i<c->second.size();i++){ Cust& k=c->second[i];
        f<<"C\t"<<c->first<<"\t"<<k.name<<"\n"; for(size_t q=0;q<k.qs.size();q++) f<<"Q\t"<<c->first<<"\t"<<k.name<<"\t"<<k.qs[q]<<"\t"<<(q<k.ans.size()?k.ans[q]:"")<<"\n"; }
    f.close(); remove(DF.c_str()); rename((DF+".tmp").c_str(),DF.c_str());   // write-then-swap: a crash never corrupts the old file
}
void loadAll(){
    ifstream f(DF.c_str()); string l;
    while(getline(f,l)){ if(!l.empty()&&l[l.size()-1]=='\r') l.erase(l.size()-1); vector<string> p=splitTab(l); if(p.size()<3) continue;
        if(p[0]=="G") groups[p[1]].insert(p[2]);
        else if(p[0]=="T") types[p[1]].push_back(p[2]);
        else if(p[0]=="D"&&p.size()>=5){ Dataset d; d.from=p[1]; d.name=p[2]; d.scope=p[3]; stringstream ss(p[4]); string x;
            while(getline(ss,x,',')){ try{ d.v.push_back(stod(x)); }catch(...){} } inbox.push_back(d); }
        else if(p[0]=="M"&&p.size()>=4){ Msg m; m.from=p[1]; m.to=p[2]; m.text=p[3]; msgs.push_back(m); }
        else if(p[0]=="C"){ Cust k; k.name=p[2]; custs[p[1]].push_back(k); }
        else if(p[0]=="Q"&&p.size()>=5){ vector<Cust>& cs=custs[p[1]]; for(size_t i=0;i<cs.size();i++) if(cs[i].name==p[2]){ cs[i].qs.push_back(p[3]); if(!p[4].empty()) cs[i].ans.push_back(p[4]); break; } } }
}

void sendAll(int c,const string& s){ size_t o=0; while(o<s.size()){ int n=send(c,s.data()+o,(int)(s.size()-o),0); if(n<=0) break; o+=n; } }
void respond(int c,int code,const string& body,const string& ct="application/json"){
    string st=code==200?"200 OK":code==400?"400 Bad Request":code==401?"401 Unauthorized":code==403?"403 Forbidden":code==404?"404 Not Found":code==405?"405 Method Not Allowed":"429 Too Many Requests";
    ostringstream h; h<<"HTTP/1.1 "<<st<<"\r\nContent-Type: "<<ct<<"\r\nContent-Length: "<<body.size()<<"\r\nCache-Control: no-store\r\n"
      "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n"
      "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n";
    sendAll(c,h.str()+body);
}
void fail(int c,int code,const string& msg){ respond(c,code,"{\"error\":\""+jesc(msg)+"\"}"); }

void handle(int c){
    string buf; char t[4096]; size_t he=string::npos, cl=0;
    while(buf.size()<70000){ int n=recv(c,t,sizeof t,0); if(n<=0) break; buf.append(t,n);
        if(he==string::npos){ he=buf.find("\r\n\r\n"); if(he!=string::npos){ string hd=buf.substr(0,he); for(size_t i=0;i<hd.size();i++) hd[i]=tolower(hd[i]);
            size_t p=hd.find("content-length:"); if(p!=string::npos) cl=(size_t)atol(hd.c_str()+p+15); if(cl>20000){fail(c,400,"Too large");return;} } }
        if(he!=string::npos&&buf.size()>=he+4+cl) break; }
    if(he==string::npos){fail(c,400,"Bad request");return;}
    string head=buf.substr(0,he), body=buf.substr(he+4,cl), meth, path; { istringstream rl(head); rl>>meth>>path; }
    string tok; { string lh=head; for(size_t i=0;i<lh.size();i++) lh[i]=tolower(lh[i]); size_t p=lh.find("authorization: bearer ");
        if(p!=string::npos){ size_t e=head.find("\r\n",p); tok=head.substr(p+22,e==string::npos?string::npos:e-p-22); } }
    string u; map<string,pair<string,time_t> >::iterator si=sess.find(tok); if(si!=sess.end()){ if(si->second.second>time(0)) u=si->second.first; else sess.erase(si); }

    if(meth=="GET"&&(path=="/"||path=="/index.html")){ ifstream f("index.html",ios::binary); if(!f){fail(c,404,"index.html missing");return;}
        stringstream s; s<<f.rdbuf(); respond(c,200,s.str(),"text/html; charset=utf-8"); return; }
    if(path.compare(0,5,"/api/")!=0){fail(c,404,"Not found");return;}
    if(path=="/api/export"&&meth=="GET"){ if(u.empty()){fail(c,401,"Login required");return;}
        if(adminName.empty()||u!=adminName){fail(c,403,"Admin only");return;}
        string o="{\"users\":["; bool first=true;   // password hashes are never exported
        for(map<string,User>::iterator it2=users.begin();it2!=users.end();++it2){ loadRes(it2->first); o+=(first?"":",")+stateJson(it2->first); first=false; }
        respond(c,200,o+"]}"); return; }
    if(path=="/api/state"&&meth=="GET"){ if(u.empty()){fail(c,401,"Login required");return;} respond(c,200,stateJson(u)); return; }
    if(meth!="POST"){fail(c,405,"POST only");return;}
    map<string,string> f=parseForm(body);

    if(path=="/api/register"){ string n=f["u"],p=f["p"];
        if(!validName(n)){fail(c,400,"Username: 3-20 letters, digits or _");return;}
        if(users.count(n)){fail(c,400,"Username taken");return;}
        if(!strongPw(p)){fail(c,400,"Password needs 10+ chars with upper, lower, digit and symbol");return;}
        if(users.empty()){ ofstream a("admin.cfg"); a<<n; adminName=n; }   // first user becomes admin
        User x; x.salt=makeSalt(); x.hash=hashPw(p,x.salt); users[n]=x; saveUsers(); respond(c,200,"{\"ok\":1}"); return; }
    if(path=="/api/login"){ string n=f["u"]; pair<int,time_t>& L=lockout[n];
        if(L.first>=5&&time(0)<L.second){fail(c,429,"Too many attempts. Try again in a few minutes.");return;}
        User d; d.salt="0000000000000000"; d.hash=string(64,'0'); map<string,User>::iterator it=users.find(n); bool ok=it!=users.end(); if(ok) d=it->second;
        bool match=safeEq(hashPw(f["p"],d.salt),d.hash)&&ok;   // always hashes: no user-enumeration timing leak
        if(!match){ L.first++; if(L.first>=5) L.second=time(0)+300; fail(c,401,"Invalid credentials"); return; }
        L.first=0; loadRes(n); if(types[n].empty()){ types[n].push_back("Material"); types[n].push_back("Equipment"); types[n].push_back("People"); types[n].push_back("Budget"); }
        string tk=makeSalt()+makeSalt(); sess[tk]=make_pair(n,time(0)+3600);
        respond(c,200,"{\"token\":\""+tk+"\","+stateJson(n).substr(1)); return; }
    if(u.empty()){fail(c,401,"Login required");return;}
    vector<Res>& r=store[u];

    if(path=="/api/logout"){ sess.erase(tok); respond(c,200,"{\"ok\":1}"); return; }
    if(path=="/api/passwd"){ pair<int,time_t>& L=lockout[u];
        if(L.first>=5&&time(0)<L.second){fail(c,429,"Too many attempts. Try again in a few minutes.");return;}
        User& cur=users[u];
        if(!safeEq(hashPw(f["op"],cur.salt),cur.hash)){ L.first++; if(L.first>=5) L.second=time(0)+300; fail(c,401,"Current password is wrong"); return; }
        if(!strongPw(f["np"])){fail(c,400,"New password needs 10+ chars with upper, lower, digit and symbol");return;}
        L.first=0; cur.salt=makeSalt(); cur.hash=hashPw(f["np"],cur.salt); saveUsers();   // fresh salt on every change
        for(map<string,pair<string,time_t> >::iterator s2=sess.begin();s2!=sess.end();){ if(s2->second.first==u&&s2->first!=tok) sess.erase(s2++); else ++s2; }   // log out other devices
        respond(c,200,"{\"ok\":1}"); return; }
    if(path=="/api/res"){ double q=-1; try{q=stod(f["qty"]);}catch(...){}
        if(!cleanText(f["name"],30)||!(q>=0&&q<1e12)||find(types[u].begin(),types[u].end(),f["type"])==types[u].end()){fail(c,400,"Invalid resource");return;}
        Res x; x.name=f["name"]; x.type=f["type"]; x.qty=q; r.push_back(x); saveRes(u); }
    else if(path=="/api/resdel"){ int i=atoi(f["i"].c_str()); if(i<0||i>=(int)r.size()){fail(c,400,"Bad index");return;} r.erase(r.begin()+i); saveRes(u); }
    else if(path=="/api/resedit"){ int i=atoi(f["i"].c_str()); double q=-1; try{q=stod(f["qty"]);}catch(...){}
        if(i<0||i>=(int)r.size()||!(q>=0&&q<1e12)){fail(c,400,"Invalid edit");return;} r[i].qty=q; saveRes(u); }
    else if(path=="/api/type"){ if(!validName(f["name"])){fail(c,400,"Type: 3-20 letters/digits");return;} types[u].push_back(f["name"]); }
    else if(path=="/api/group"){ string g=f["name"]; if(!validName(g)){fail(c,400,"Group: 3-20 letters/digits");return;}
        if(f["join"]=="1"&&!groups.count(g)){fail(c,400,"No such group");return;} groups[g].insert(u); }
    else if(path=="/api/send"){ string g=f["group"],sc=f["scope"]=="wide"?"wide":"local";
        if(!groups.count(g)||!groups[g].count(u)||!cleanText(f["name"],30)){fail(c,400,"Join the group and name the dataset");return;}
        Dataset d; d.from=u; d.name=f["name"]; for(size_t i=0;i<r.size();i++) d.v.push_back(r[i].qty);
        for(set<string>::iterator m=groups[g].begin();m!=groups[g].end();++m){ Dataset x=d; x.scope=sc+":"+g+":"+*m; inbox.push_back(x); } }
    else if(path=="/api/msg"){ if(!users.count(f["to"])||!cleanText(f["text"],300)){fail(c,400,"Unknown user or empty message");return;}
        Msg m; m.from=u; m.to=f["to"]; m.text=f["text"]; msgs.push_back(m); }
    else if(path=="/api/cust"){ if(!cleanText(f["name"],40)||f["name"].size()<2){fail(c,400,"Invalid name");return;} for(size_t i=0;i<custs[u].size();i++) if(custs[u][i].name==f["name"]){fail(c,400,"Customer already exists");return;}
        Cust k; k.name=f["name"]; custs[u].push_back(k); }
    else if(path=="/api/ask"||path=="/api/answer"){ bool done=false; vector<Cust>& cs=custs[u];
        for(size_t i=0;i<cs.size()&&!done;i++) if(cs[i].name==f["name"]){ done=true;
            if(path=="/api/ask"){ if(!cleanText(f["q"],300)){fail(c,400,"Empty question");return;} cs[i].qs.push_back(f["q"]); }
            else { if(cs[i].ans.size()>=cs[i].qs.size()||!cleanText(f["a"],600)){fail(c,400,"Nothing to answer");return;} cs[i].ans.push_back(f["a"]); } }
        if(!done){fail(c,400,"Customer not found");return;} }
    else { fail(c,404,"Unknown endpoint"); return; }
    saveAll();   // persist every change
    respond(c,200,stateJson(u));
}

int main(){
#ifdef _WIN32
    WSADATA w; WSAStartup(MAKEWORD(2,2),&w);
#endif
    loadUsers(); loadAll(); { ifstream a("admin.cfg"); getline(a,adminName); if(!adminName.empty()&&adminName[adminName.size()-1]=='\r') adminName.erase(adminName.size()-1); }
    int s=(int)socket(AF_INET,SOCK_STREAM,0); int one=1; setsockopt(s,SOL_SOCKET,SO_REUSEADDR,(const char*)&one,sizeof one);
    sockaddr_in a; memset(&a,0,sizeof a); a.sin_family=AF_INET; a.sin_port=htons(8080); a.sin_addr.s_addr=inet_addr("127.0.0.1");
    if(bind(s,(sockaddr*)&a,sizeof a)!=0||listen(s,16)!=0){ cout<<"Cannot listen on port 8080 (already in use?)\n"; return 1; }
    cout<<"NEXUS running: open http://127.0.0.1:8080 in your browser. Ctrl+C to stop.\n";
    while(true){ int c=(int)accept(s,0,0); if(c<0) continue;
#ifdef _WIN32
        DWORD to=5000; setsockopt(c,SOL_SOCKET,SO_RCVTIMEO,(const char*)&to,sizeof to);
#else
        timeval to; to.tv_sec=5; to.tv_usec=0; setsockopt(c,SOL_SOCKET,SO_RCVTIMEO,(const char*)&to,sizeof to);
#endif
        handle(c); CLOSESOCK(c); }
}
