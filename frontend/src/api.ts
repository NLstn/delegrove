export type Profile={ID:string;Name:string;Model:string;Version:number};
export type Session={ID:string;Title:string;Repository:string;Prompt:string;Model:string;Status:string;RunnerMode:string;CreatedAt:string;UpdatedAt:string;ProfileID:string;ProfileVersion:number};
export type SessionEvent={ID:string;SessionID:string;Kind:string;Message:string;CreatedAt:string};
export type TeamRole = 'member' | 'team_admin';
export type TeamAccess = {
 id: string;
 name: string;
 role: TeamRole;
 manualRole?: TeamRole;
 managedRole?: TeamRole;
};
export type BrowserSession = {
 mode: 'development' | 'oidc';
 user: {
  id: string;
  email: string;
  access: { platformAdmin: boolean; teams: TeamAccess[]; groupSync: boolean; refreshGroups: boolean };
 } | null;
};
type Collection<T>={value:T[]};
async function request<T>(path:string,init?:RequestInit):Promise<T>{
 const response=await fetch(path,{...init,headers:{Accept:'application/json',...(init?.body?{'Content-Type':'application/json'}:{}),...init?.headers}});
 if(!response.ok){const body=await response.json().catch(()=>null);throw new Error(body?.error?.message??`Request failed (${response.status})`)}
 if(response.status===204)return undefined as T;
 return response.json();
}
export const api={
 browserSession:()=>request<BrowserSession>('/auth/session'),
 health:()=>request<{status:string;runnerMode:string}>('/healthz'),
 profiles:()=>request<Collection<Profile>>('/odata/Profiles?$orderby=Name'),
 sessions:()=>request<Collection<Session>>('/odata/Sessions?$orderby=CreatedAt%20desc&$top=100'),
 events:(id:string)=>request<Collection<SessionEvent>>(`/odata/Sessions(${id})/Events?`+new URLSearchParams({'$orderby':'CreatedAt desc','$top':'100'})),
 createSession:(data:{Title:string;Repository:string;Prompt:string;ProfileID:string})=>request<Session>('/odata/Sessions',{method:'POST',body:JSON.stringify(data)}),
 rename:(id:string,Title:string)=>request<void>(`/odata/Sessions(${id})`,{method:'PATCH',body:JSON.stringify({Title})}),
 cancel:(id:string)=>request<void>(`/odata/Sessions(${id})/Delegrove.Cancel`,{method:'POST',body:'{}'})
};
