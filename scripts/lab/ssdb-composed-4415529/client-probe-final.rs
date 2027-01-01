// AI work, NOT RELEASE, not independently reviewed by a human specialist.
use libssdb::client::{Session,Scalar,ScalarRef,Outcome};
use sha2::{Sha256,Digest};
use std::path::Path;
fn id(n:u8,k:u8)->[u8;16]{let mut a=[202;16];a[0]=n;a[1]=k;a}
fn main(){
 let a:Vec<String>=std::env::args().collect();
 assert!(a.len()==5);
 let mode=&a[1];let phase=if mode=="before"{1}else{2};
 let s=Session::open(Path::new(&a[2])).unwrap();
 let empty=s.bind("empty").unwrap();
 let records=s.bind("records").unwrap();
 let snap=empty.projection_snapshot(id(phase,1)).unwrap();
 assert_eq!(snap.schema_revision(),1);
 assert_eq!(empty.endpoint().records,4);
 assert!(snap.page(id(phase,0),&[0,1],None,16).is_err());
 let p=snap.page(id(phase,2),&[0,1],None,4).unwrap();
 assert!(p.rows.is_empty()&&p.next_after.is_none());
 snap.verify_current(id(phase,3)).unwrap();
 let snap=records.projection_snapshot(id(phase,4)).unwrap();
 let gen=snap.generation();assert_eq!(snap.schema_revision(),1);
 if phase==1 {assert_eq!(gen,36)} else {assert_eq!(gen,a[4].parse::<u64>().unwrap())}
 let mut after=None;
 let mut count=0u64;
 let mut digest=Sha256::new();
 let mut expected_digest=Sha256::new();
 let mut extra=false;
 for page in 0..24u8 {
   let p=snap.page(id(phase,10+page),&[0,1],after,4).unwrap();
   assert_eq!(p.generation,gen);
   for r in p.rows {
     count+=1;
     assert_eq!(r.row,count);
     if r.row<=80{
       let ver=match r.row {1..=59=>1,60..=70=>2,71..=79=>3,_=>36};
       let v=format!("synthetic-{}",r.row);
       assert_eq!(r.version,ver);
       assert_eq!(r.values,vec![Scalar::Text(v.clone()),Scalar::Integer(r.row as i64-1)]);
       let [Scalar::Text(t),Scalar::Integer(i)]=r.values.as_slice() else {panic!("wrong row shape")};
       for d in [&mut digest] {d.update(r.row.to_be_bytes());d.update(r.version.to_be_bytes());d.update((t.len() as u32).to_be_bytes());d.update(t.as_bytes());d.update(i.to_be_bytes())}
       expected_digest.update(count.to_be_bytes());expected_digest.update((ver as u64).to_be_bytes());expected_digest.update((v.len() as u32).to_be_bytes());expected_digest.update(v.as_bytes());expected_digest.update((count as i64-1).to_be_bytes());
     }else{
       assert_eq!(phase,2);assert_eq!(r.row,81);assert_eq!(r.version,gen);
       assert_eq!(r.values,vec![Scalar::Text("acknowledged-extra".into()),Scalar::Integer(80)]);extra=true;
     }
   }
   match p.next_after{Some(x)=>{assert!(x>after.unwrap_or(0));after=Some(x)},None=>break}
 }
 assert_eq!(count,if phase==1{80}else{81});
 assert_eq!(extra,phase==2);
 assert_eq!(digest.clone().finalize(),expected_digest.finalize());
 snap.verify_current(id(phase,40)).unwrap();
 let stale=Session::open(Path::new(&a[3])).unwrap().bind("records").unwrap();
 assert!(stale.read(id(phase,41),1,&[0,1]).is_err());
 assert!(records.read(id(phase,42),1,&[2]).is_err());
 let gen=if phase==1{records.insert(id(phase,43),81,&[ScalarRef::Text("acknowledged-extra"),ScalarRef::Integer(80)]).unwrap()}else{gen};
 assert!(gen>36);
 match records.read(id(phase,44),81,&[0,1]).unwrap(){
   Outcome::Data{version,bytes}=>{
     assert_eq!(version,gen);assert_eq!(libssdb::client::decode_scalars(&bytes).unwrap(),vec![Scalar::Text("acknowledged-extra".into()),Scalar::Integer(80)]);
   },o=>panic!("missing acknowledged row {o:?}"),
 }
 println!("count={count} original_digest={:x} generation={gen} extra_readback=true stale_epoch_refused=true",digest.finalize());
}
