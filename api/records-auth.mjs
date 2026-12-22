import { handleLearning } from './learning.mjs';
export default function handler(req,res){
 if(req.body?.action!=='admin_login'){res.setHeader('Cache-Control','private, no-store');return res.status(404).json({error:'NOT_FOUND'});}
 return handleLearning(req,res,true);
}
