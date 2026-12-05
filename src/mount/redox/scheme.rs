use core::cell::RefCell;
use core::unreachable;
use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::mem;
use std::str;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use alloc::borrow::Cow;
use libredox::Fd;
use pollster::block_on;
use redox_path::RedoxReference;
use redox_path::RedoxScheme;
use redox_path::RedoxStr;
use redox_scheme::scheme::SchemeAsync;
use redox_scheme::{CallerCtx, OpenResult, SendFdRequest, Socket, scheme::SchemeSync};
use smallvec::SmallVec;
use syscall::FobtainFdFlags;
use syscall::MunmapFlags;
use syscall::data::{Stat, StatVfs, StdFsCallMeta, TimeSpec};
use syscall::dirent::DirentBuf;
use syscall::error::{
    EACCES, EBADF, EBUSY, EEXIST, EINVAL, EIO, EISDIR, ELOOP, ENOENT, ENOTDIR, ENOTEMPTY,
    EOPNOTSUPP, EPERM, EXDEV, Error, Result,
};
use syscall::flag::{
    EventFlags, MapFlags, O_ACCMODE, O_CREAT, O_DIRECTORY, O_EXCL, O_NOFOLLOW, O_RDONLY, O_RDWR,
    O_STAT, O_SYMLINK, O_TRUNC, O_WRONLY, StdFsCallKind,
};
use syscall::schemev2::NewFdFlags;

use redox_path::RedoxPath;

use crate::mount::redox::resource::OpaqueResource;
use crate::{BLOCK_SIZE, Disk, FileSystem, Node, Transaction, TreeData, TreePtr};

use super::resource::{DirResource, Entry, FileMmapInfo, FileResource, Resource};

enum Handle<D: Disk> {
    ResourceDir((RefCell<Option<DirResource>>, PhantomData<D>)),
    ResourceFile((RefCell<Option<FileResource>>, PhantomData<D>)),
    ResourceExternal((String, PhantomData<D>)),
    SchemeRoot,
}

enum ResolveResult<'a, T> {
    Normal(T),
    External(RedoxPath<'a>),
}

impl<'a, T> ResolveResult<'a, T>
where
    T: Sized,
{
    pub fn normal(self) -> Result<T> {
        match self {
            ResolveResult::Normal(t) => Ok(t),
            ResolveResult::External(_) => Err(Error::new(EXDEV)),
        }
    }
}

impl<D: Disk> Handle<D> {
    pub async fn with_resource<T>(
        &self,
        mut f: impl AsyncFnMut(&OpaqueResource) -> T,
    ) -> Result<T> {
        match self {
            Handle::ResourceDir(v) => {
                let mut v = v.0.borrow_mut();
                let inner = v.take().unwrap();
                let opaque_resource = OpaqueResource::Dir(inner);
                let result = f(&opaque_resource).await;
                let OpaqueResource::Dir(inner) = opaque_resource else {
                    unreachable!()
                };
                v.replace(inner);
                Ok(result)
            }
            Handle::ResourceFile(v) => {
                let mut v = v.0.borrow_mut();
                let inner = v.take().unwrap();
                let opaque_resource = OpaqueResource::File(inner);
                let result = f(&opaque_resource).await;
                let OpaqueResource::File(inner) = opaque_resource else {
                    unreachable!()
                };
                v.replace(inner);
                Ok(result)
            }
            Handle::ResourceExternal(_) => Err(Error::new(EXDEV)),
            Handle::SchemeRoot => Err(Error::new(EBADF)),
        }
    }

    pub async fn with_resource_mut<T>(
        &mut self,
        mut f: impl AsyncFnMut(&mut OpaqueResource) -> T,
    ) -> Result<T> {
        match self {
            // we do this mess to work around the fact that `OpaqueResource` cannot hold
            // both a mutable and an immutable reference to `FileResource` or `DirResource`.
            // By using `RefCell` we get mutablity. By using an `Option` we can move the resource
            // out of the `Option`, call the user provided function and move it back into
            // the `Option`.
            Handle::ResourceDir(v) => {
                let mut v = v.0.borrow_mut();
                let inner = v.take().unwrap();
                let mut opaque_resource = OpaqueResource::Dir(inner);
                let result = f(&mut opaque_resource).await;
                let OpaqueResource::Dir(inner) = opaque_resource else {
                    unreachable!()
                };
                assert!(v.replace(inner).is_none());
                Ok(result)
            }
            Handle::ResourceFile(v) => {
                let mut v = v.0.borrow_mut();
                let inner = v.take().unwrap();
                let mut opaque_resource = OpaqueResource::File(inner);
                let result = f(&mut opaque_resource).await;
                let OpaqueResource::File(inner) = opaque_resource else {
                    unreachable!()
                };
                assert!(v.replace(inner).is_none());
                Ok(result)
            }
            Handle::ResourceExternal(_) => Err(Error::new(EXDEV)),
            Handle::SchemeRoot => Err(Error::new(EBADF)),
        }
    }
}

pub struct FileScheme<'sock, D: Disk> {
    scheme_name: RedoxScheme<'sock>,
    mounted_path: String,
    pub(crate) fs: FileSystem<D>,
    socket: &'sock Socket,
    next_id: AtomicUsize,
    handles: BTreeMap<usize, Handle<D>>,
    fmap: super::resource::Fmaps,

    // Map of file id to other scheme's file descriptor.
    other_scheme_fd_map: BTreeMap<u32, Fd>,

    proc_creds_capability: Fd,
}

impl<'sock, D: Disk> FileScheme<'sock, D> {
    pub fn new(
        scheme_name: String,
        mounted_path: String,
        fs: FileSystem<D>,
        socket: &'sock Socket,
    ) -> Result<FileScheme<'sock, D>> {
        Ok(FileScheme {
            scheme_name: RedoxScheme::new(scheme_name)
                .expect("scheme name for FileScheme is not valid"),
            mounted_path,
            fs,
            socket,
            next_id: AtomicUsize::new(1),
            handles: BTreeMap::new(),
            fmap: BTreeMap::new(),
            other_scheme_fd_map: BTreeMap::new(),
            proc_creds_capability: {
                libredox::Fd::open(
                    "/scheme/proc/proc-creds-capability",
                    libredox::flag::O_RDONLY,
                    0,
                )?
            },
        })
    }

    /// Resolve a symbolic link of given `node`. `full_path` must be non-canonicalized path from root node.
    async fn resolve_symlink<'a>(
        scheme_name: &RedoxScheme<'sock>,
        tx: &mut Transaction<'_, D>,
        uid: u32,
        gid: u32,
        full_path: RedoxReference<'a>,
        node: TreeData<Node>,
        nodes: &mut SmallVec<[(TreeData<Node>, String); 16]>,
    ) -> Result<ResolveResult<'a, RedoxReference<'a>>> {
        let atime = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        // symbolic link is relative to this part of the url
        let mut working_dir = full_path.dirname();
        // node of the link
        let mut node = node;

        for _ in 0..64 {
            // XXX What should the limit be?
            assert!(node.data().is_symlink());
            let mut buf = [0; 4096];
            let count = tx
                .read_node(
                    node.ptr(),
                    0,
                    &mut buf,
                    atime.as_secs(),
                    atime.subsec_nanos(),
                )
                .await?;

            let path = str::from_utf8(&buf[..count]).or(Err(Error::new(EINVAL)))?;
            let path = RedoxStr::new(path).ok_or(Error::new(EINVAL))?;
            let target_reference = match path {
                RedoxStr::Absolute(redox_path) => {
                    if redox_path
                        .get_scheme()
                        .is_some_and(|s| s.as_ref() != scheme_name.as_ref())
                    {
                        // The remaining path will get appended by `path_nodes`
                        return Ok(ResolveResult::External(redox_path.into_owned()));
                    }
                    redox_path.to_reference()
                }
                RedoxStr::Relative(redox_reference) => {
                    working_dir.join_checked(redox_reference).canonical()
                }
            };

            nodes.clear();
            match Self::path_nodes(
                scheme_name,
                tx,
                TreePtr::root(),
                &target_reference,
                uid,
                gid,
                nodes,
            )
            .await?
            {
                ResolveResult::Normal(Some((next_node, next_node_name))) => {
                    if !next_node.data().is_symlink() {
                        nodes.push((next_node, next_node_name));
                        return Ok(ResolveResult::Normal(target_reference.into_owned()));
                    }
                    node = next_node;
                    working_dir = target_reference.dirname()
                }
                ResolveResult::Normal(None) => return Err(Error::new(ENOENT)),
                // Should have appended the remaining path
                ResolveResult::External(redox_path) => {
                    return Ok(ResolveResult::External(redox_path.into_owned()));
                }
            }
        }
        Err(Error::new(ELOOP))
    }

    async fn open(
        &mut self,
        url: RedoxReference<'_>,
        flags: usize,
        ctx: &CallerCtx,
    ) -> Result<OpenResult> {
        self.open_internal(TreePtr::root(), url, flags, ctx).await
    }

    async fn open_internal(
        &mut self,
        start_ptr: TreePtr<Node>,
        path: RedoxReference<'_>,
        flags: usize,
        ctx: &CallerCtx,
    ) -> Result<OpenResult> {
        let CallerCtx { uid, gid, .. } = *ctx;

        // println!("Open '{}' {:X}", &path, flags);

        //TODO: try to move things into one transaction
        let scheme_name = &self.scheme_name;
        let mut nodes = SmallVec::new();
        let node_opt = self
            .fs
            .tx(async |tx| {
                Self::path_nodes(scheme_name, tx, start_ptr, &path, uid, gid, &mut nodes).await
            })
            .await?;
        let parent_ptr_opt = nodes.last().map(|x| x.0.ptr());
        let handle: Handle<D> = match node_opt {
            ResolveResult::External(path) => return self.open_external(path, flags).await,
            ResolveResult::Normal(Some((node, _node_name))) => {
                if flags & (O_CREAT | O_EXCL) == O_CREAT | O_EXCL {
                    return Err(Error::new(EEXIST));
                } else if node.data().is_dir() {
                    if flags & O_ACCMODE == O_RDONLY {
                        if !node.data().permission(uid, gid, Node::MODE_READ) {
                            // println!("dir not readable {:o}", node.data().mode);
                            return Err(Error::new(EACCES));
                        }

                        let mut children = Vec::new();

                        self.fs
                            .tx(async |tx| tx.child_nodes(node.ptr(), &mut children).await)
                            .await?;

                        let mut data = Vec::new();
                        for child in children.iter() {
                            if let Some(child_name) = child.name() {
                                data.push(Entry {
                                    node_ptr: child.node_ptr(),
                                    name: child_name.to_string(),
                                });
                            }
                        }

                        Handle::ResourceDir((
                            RefCell::new(Some(DirResource::new(
                                path.to_string(),
                                parent_ptr_opt,
                                node.ptr(),
                                Some(data),
                                uid,
                            ))),
                            PhantomData,
                        ))
                    } else if flags & O_WRONLY == O_WRONLY {
                        // println!("{:X} & {:X}: EISDIR {}", flags, O_DIRECTORY, path);
                        return Err(Error::new(EISDIR));
                    } else {
                        Handle::ResourceDir((
                            RefCell::new(Some(DirResource::new(
                                path.to_string(),
                                parent_ptr_opt,
                                node.ptr(),
                                None,
                                uid,
                            ))),
                            PhantomData,
                        ))
                    }
                } else if node.data().is_symlink()
                    && !(flags & O_NOFOLLOW == O_NOFOLLOW)
                    // TODO: Old relibc symlink traversal, delete this condition later
                    && !(flags & O_SYMLINK == O_SYMLINK && flags & O_RDONLY == O_RDONLY)
                {
                    // Without O_NOFOLLOW, we have to continue traversing symlink
                    let mut resolve_nodes = SmallVec::new();
                    let resolved = self
                        .fs
                        .tx(async |tx| {
                            Self::resolve_symlink(
                                scheme_name,
                                tx,
                                uid,
                                gid,
                                path,
                                node,
                                &mut resolve_nodes,
                            )
                            .await
                        })
                        .await?;
                    return match resolved {
                        ResolveResult::Normal(redox_reference) => {
                            Box::pin(self.open(redox_reference, flags, ctx)).await
                        }
                        ResolveResult::External(redox_path) => {
                            self.open_external(redox_path, flags).await
                        }
                    };
                } else if node.data().is_symlink()
                    && flags & O_NOFOLLOW == O_NOFOLLOW
                    && flags & O_STAT != O_STAT
                {
                    return Err(Error::new(ELOOP));
                } else if !node.data().is_symlink() && flags & O_SYMLINK == O_SYMLINK {
                    return Err(Error::new(EINVAL));
                } else {
                    let node_ptr = node.ptr();

                    if flags & O_DIRECTORY == O_DIRECTORY {
                        // println!("{:X} & {:X}: ENOTDIR {}", flags, O_DIRECTORY, path);
                        return Err(Error::new(ENOTDIR));
                    }

                    if (flags & O_ACCMODE == O_RDONLY || flags & O_ACCMODE == O_RDWR)
                        && !node.data().permission(uid, gid, Node::MODE_READ)
                    {
                        // println!("file not readable {:o}", node.data().mode);
                        return Err(Error::new(EACCES));
                    }

                    if (flags & O_ACCMODE == O_WRONLY || flags & O_ACCMODE == O_RDWR)
                        && !node.data().permission(uid, gid, Node::MODE_WRITE)
                    {
                        // println!("file not writable {:o}", node.data().mode);
                        return Err(Error::new(EACCES));
                    }

                    if node.data().is_sock()
                        && flags & O_STAT != O_STAT
                        && !node.data().permission(uid, gid, Node::MODE_WRITE)
                    {
                        return Err(Error::new(EACCES));
                    }

                    if flags & O_TRUNC == O_TRUNC {
                        if !node.data().permission(uid, gid, Node::MODE_WRITE) {
                            // println!("file not writable {:o}", node.data().mode);
                            return Err(Error::new(EACCES));
                        }

                        let mtime = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                        self.fs
                            .tx(async |tx| {
                                tx.truncate_node(node_ptr, 0, mtime.as_secs(), mtime.subsec_nanos())
                                    .await
                            })
                            .await?;
                    }

                    if flags & O_STAT != O_STAT
                        && let Some(fd) = self.other_scheme_fd_map.get(&node.id())
                    {
                        return Ok(OpenResult::OtherScheme { fd: fd.dup(b"")? });
                    }

                    Handle::ResourceFile((
                        RefCell::new(Some(FileResource::new(
                            path.to_string(),
                            parent_ptr_opt,
                            node_ptr,
                            flags,
                            uid,
                        ))),
                        PhantomData,
                    ))
                }
            }
            ResolveResult::Normal(None) => {
                if flags & O_CREAT != O_CREAT {
                    return Err(Error::new(ENOENT));
                }
                let mut last_part = String::new();
                for part in path.as_ref().split('/') {
                    if !part.is_empty() {
                        last_part = part.to_string();
                    }
                }
                if last_part.is_empty() {
                    return Err(Error::new(EPERM));
                }
                let Some((parent, _parent_name)) = nodes.last() else {
                    return Err(Error::new(EPERM));
                };
                if !parent.data().permission(uid, gid, Node::MODE_WRITE) {
                    // println!("dir not writable {:o}", parent.1.mode);
                    return Err(Error::new(EACCES));
                }

                let dir = flags & O_DIRECTORY == O_DIRECTORY;
                let mode_type = if dir {
                    Node::MODE_DIR
                } else if flags & O_SYMLINK == O_SYMLINK {
                    Node::MODE_SYMLINK
                } else {
                    Node::MODE_FILE
                };

                let node_ptr = self
                    .fs
                    .tx(async |tx| {
                        let ctime = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                        let mut node = tx
                            .create_node(
                                parent.ptr(),
                                &last_part,
                                mode_type as u16 | (flags as u16 & Node::MODE_PERM),
                                ctime.as_secs(),
                                ctime.subsec_nanos(),
                            )
                            .await?;
                        let node_ptr = node.ptr();
                        if node.data().uid() != uid || node.data().gid() != gid {
                            node.data_mut().set_uid(uid);
                            node.data_mut().set_gid(gid);
                            tx.sync_tree(node).await?;
                        }
                        Ok(node_ptr)
                    })
                    .await?;

                if dir {
                    Handle::ResourceDir((
                        RefCell::new(Some(DirResource::new(
                            path.to_string(),
                            parent_ptr_opt,
                            node_ptr,
                            None,
                            uid,
                        ))),
                        PhantomData,
                    ))
                } else {
                    Handle::ResourceFile((
                        RefCell::new(Some(FileResource::new(
                            path.to_string(),
                            parent_ptr_opt,
                            node_ptr,
                            flags,
                            uid,
                        ))),
                        PhantomData,
                    ))
                }
            }
        };

        handle
            .with_resource(async |res| -> Result<()> {
                let node_ptr = <OpaqueResource as Resource<D>>::node_ptr(res);
                {
                    let fmap_info = self
                        .fmap
                        .entry(node_ptr.id())
                        .or_insert_with(FileMmapInfo::new);
                    if !fmap_info.in_use() {
                        // Notify filesystem of open
                        self.fs.tx(async |tx| tx.on_open_node(node_ptr)).await?;
                    }
                    fmap_info.open_fds += 1;
                    Ok(())
                }
            })
            .await
            .unwrap()?;

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.handles.insert(id, handle);

        Ok(OpenResult::ThisScheme {
            number: id,
            flags: NewFdFlags::POSITIONED,
        })
    }

    async fn open_external(
        &mut self,
        redox_path: RedoxPath<'_>,
        flags: usize,
    ) -> Result<OpenResult> {
        if flags & syscall::O_SYMLINK == 0 || flags & syscall::O_CREAT != 0 {
            // Handle::ResourceExternal is relibc internal behavior which relibc should resolve
            // into by open() from the path of this `fpath` before returning the handle to user
            return Err(Error::new(EXDEV));
        }
        let path = redox_path.to_standard().to_string();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let handle = Handle::ResourceExternal((path, PhantomData));
        self.handles.insert(id, handle);
        Ok(OpenResult::ThisScheme {
            number: id,
            flags: NewFdFlags::POSITIONED,
        })
    }

    async fn unlink_internal(
        &mut self,
        start_ptr: TreePtr<Node>,
        path: &RedoxReference<'_>,
        flags: usize,
        uid: u32,
        gid: u32,
    ) -> Result<()> {
        // println!("Unlinkat '{}' flags: {:X}", path, flags);

        let scheme_name = &self.scheme_name;

        let unlink_result = self
            .fs
            .tx(async |tx| {
                let mut nodes = SmallVec::new();

                let Some((child, child_name)) =
                    Self::path_nodes(scheme_name, tx, start_ptr, path, uid, gid, &mut nodes)
                        .await?
                        .normal()?
                else {
                    return Err(Error::new(ENOENT));
                };

                let Some((parent, _parent_name)) = nodes.last() else {
                    return Err(Error::new(EPERM));
                };

                if !parent.data().permission(uid, gid, Node::MODE_WRITE) {
                    // println!("dir not writable {:o}", parent.1.mode);
                    return Err(Error::new(EACCES));
                }

                // Check AT_REMOVEDIR
                if flags & syscall::AT_REMOVEDIR == syscall::AT_REMOVEDIR {
                    // --- rmdir ---
                    if child.data().is_dir() {
                        if !child.data().permission(uid, gid, Node::MODE_WRITE) {
                            return Err(Error::new(EACCES));
                        }
                        tx.remove_node(parent.ptr(), &child_name, Node::MODE_DIR)
                            .await
                    } else {
                        Err(Error::new(ENOTDIR))
                    }
                } else {
                    // --- unlink ---
                    if !child.data().is_dir() {
                        if child.data().uid() != uid && uid != 0 {
                            // println!("file not owned by current user {}", parent.1.uid);
                            return Err(Error::new(EACCES));
                        }

                        let mode = if child.data().is_symlink() {
                            Node::MODE_SYMLINK
                        } else if child.data().is_sock() {
                            Node::MODE_SOCK
                        } else {
                            Node::MODE_FILE
                        };

                        tx.remove_node(parent.ptr(), &child_name, mode).await
                    } else {
                        Err(Error::new(EISDIR))
                    }
                }
            })
            .await;

        let Some(node_id) = unlink_result? else {
            return Ok(());
        };

        let _ = self.other_scheme_fd_map.remove(&node_id);

        Ok(())
    }

    async fn path_nodes<'a>(
        scheme_name: &RedoxScheme<'sock>,
        tx: &mut Transaction<'_, D>,
        start_ptr: TreePtr<Node>,
        path: &'a RedoxReference<'a>,
        uid: u32,
        gid: u32,
        nodes: &mut SmallVec<[(TreeData<Node>, String); 16]>,
    ) -> Result<ResolveResult<'a, Option<(TreeData<Node>, String)>>> {
        let mut parts = path
            .as_ref()
            .split('/')
            .filter(|part| !part.is_empty() && *part != ".")
            .peekable();
        let mut part_opt: Option<&str> = None;
        let mut node_ptr = start_ptr;
        let mut node_name = String::new();
        loop {
            let node_res = match part_opt {
                None => tx.read_tree(node_ptr).await,
                Some(part) => {
                    node_name = part.to_string();
                    tx.find_node(node_ptr, part).await
                }
            };

            part_opt = parts.next();
            if let Some(part) = part_opt {
                let node = node_res?;
                if !node.data().permission(uid, gid, Node::MODE_EXEC) {
                    return Err(Error::new(EACCES));
                }
                if node.data().is_symlink() {
                    let mut url = String::new();
                    for (_parent, parent_name) in nodes.iter() {
                        if !url.is_empty() {
                            url.push('/');
                        }
                        url.push_str(&parent_name);
                    }
                    let url = RedoxReference::new(url).ok_or(Error::new(EINVAL))?;
                    if let ResolveResult::External(mut path) = Box::pin(Self::resolve_symlink(
                        scheme_name,
                        tx,
                        uid,
                        gid,
                        url,
                        node,
                        nodes,
                    ))
                    .await?
                    {
                        path = path.join(part).ok_or(Error::new(EINVAL))?;
                        while let Some(part) = parts.next() {
                            path = path.join(part).ok_or(Error::new(EINVAL))?;
                        }
                        return Ok(ResolveResult::External(path));
                    }
                    node_ptr = nodes.last().unwrap().0.ptr();
                } else if !node.data().is_dir() {
                    return Err(Error::new(ENOTDIR));
                } else {
                    node_ptr = node.ptr();
                    nodes.push((node, part.to_string()));
                }
            } else {
                return Ok(ResolveResult::Normal(match node_res {
                    Ok(node) => Some((node, node_name)),
                    Err(err) => match err.errno {
                        ENOENT => None,
                        _ => return Err(err),
                    },
                }));
            }
        }
    }

    /// returns (orig_parent_ptr, orig_node, new_parent, new_name)
    async fn validate_new_link<'a>(
        scheme_name: &'_ RedoxScheme<'sock>,
        file: &'_ dyn Resource<D>,
        start_ptr: TreePtr<Node>,
        new_path: &'a RedoxReference<'a>,
        uid: u32,
        gid: u32,
        tx: &mut Transaction<'_, D>,
    ) -> Result<
        (
            TreePtr<Node>,
            TreeData<Node>,
            TreeData<Node>,
            RedoxReference<'a>,
        ),
        Error,
    > {
        //TODO: Check for EINVAL
        // The new pathname contained a path prefix of the old, or, more generally,
        // an attempt was made to make a directory a subdirectory of itself.

        let start_ptr = if new_path.is_relative() {
            start_ptr
        } else {
            TreePtr::root()
        };

        let (new_path_parent, Some(new_name)) = new_path.dirname_split() else {
            return Err(Error::new(EPERM));
        };

        let new_path = match RedoxStr::from(new_path_parent)
            .as_abs()
            .and_then(|s| s.as_parts())
        {
            Some((s, _)) if &s != scheme_name => return Err(Error::new(EXDEV)),
            Some((_, r)) => r.join_checked(new_name.clone()),
            None => new_path.clone(),
        };

        let orig_parent_ptr = match file.parent_ptr_opt() {
            Some(some) => some,
            None => {
                // println!("orig is root");
                return Err(Error::new(EBUSY));
            }
        };
        let orig_node = tx.read_tree(file.node_ptr()).await?;
        if !orig_node.data().owner(uid) {
            // println!("orig_node not owned by caller {}", uid);
            return Err(Error::new(EACCES));
        }
        let mut new_nodes = SmallVec::new();
        let new_node_opt = Self::path_nodes(
            scheme_name,
            tx,
            start_ptr,
            &new_path,
            uid,
            gid,
            &mut new_nodes,
        )
        .await?
        .normal()?;

        let Some((new_parent, _)) = new_nodes.pop() else {
            return Err(Error::new(EPERM));
        };
        if !new_parent.data().owner(uid) {
            // println!("new_parent not owned by caller {}", uid);
            return Err(Error::new(EACCES));
        }
        if let Some((ref new_node, _)) = new_node_opt {
            if !new_node.data().owner(uid) {
                // println!("new dir not owned by caller {}", uid);
                return Err(Error::new(EACCES));
            }

            if new_node.data().is_dir() {
                if !orig_node.data().is_dir() {
                    // println!("orig_node is file, new is dir");
                    return Err(Error::new(EACCES));
                }

                let mut children = Vec::new();
                tx.child_nodes(new_node.ptr(), &mut children).await?;

                if !children.is_empty() {
                    // println!("new dir not empty");
                    return Err(Error::new(ENOTEMPTY));
                }
            } else {
                if orig_node.data().is_dir() {
                    // println!("orig_node is dir, new is file");
                    return Err(Error::new(ENOTDIR));
                }
            }
        }
        Ok((orig_parent_ptr, orig_node, new_parent, new_name))
    }

    async fn flink_internal(
        &mut self,
        id: usize,
        start_ptr: TreePtr<Node>,
        path: &str,
        _flags: u32,
        uid: u32,
        gid: u32,
    ) -> Result<usize> {
        let new_path = RedoxReference::new(path)
            .ok_or(Error::new(EINVAL))?
            .canonical();

        // println!("Flink {}, {} from {}, {}", id, new_path, uid, gid);

        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| {
                self.fs
                    .tx(async |tx| {
                        let (_, orig_node, new_parent, new_name) = Self::validate_new_link(
                            &self.scheme_name,
                            file,
                            start_ptr,
                            &new_path,
                            uid,
                            gid,
                            tx,
                        )
                        .await?;

                        tx.link_node(new_parent.ptr(), new_name.as_ref(), orig_node.ptr())
                            .await?;

                        <OpaqueResource as Resource<D>>::set_path(file, new_path.as_ref());
                        Ok(0)
                    })
                    .await
            })
            .await
            .flatten()
    }

    async fn frename_internal(
        &mut self,
        old_start_ptr: TreePtr<Node>,
        old_path: &str,
        new_start_ptr: TreePtr<Node>,
        new_path: &str,
        flags: u32,
        uid: u32,
        gid: u32,
    ) -> Result<usize> {
        // println!("Frename {}, {}  {} from {}, {}", old_path, new_path, flags, uid, gid);

        let old_path = RedoxReference::new(old_path)
            .ok_or(Error::new(EINVAL))?
            .canonical();
        let new_path = RedoxReference::new(new_path)
            .ok_or(Error::new(EINVAL))?
            .canonical();

        let (old_path_parent, Some(old_name)) = old_path.dirname_split() else {
            return Err(Error::new(EPERM));
        };
        let (new_path_parent, Some(new_name)) = new_path.dirname_split() else {
            return Err(Error::new(EPERM));
        };

        let scheme_name = &self.scheme_name;

        if RedoxStr::from(old_path_parent)
            .as_abs()
            .and_then(|s| s.get_scheme())
            .is_some_and(|s| &s != scheme_name)
            || RedoxStr::from(new_path_parent)
                .as_abs()
                .and_then(|s| s.get_scheme())
                .is_some_and(|s| &s != scheme_name)
        {
            return Err(Error::new(EXDEV));
        }

        let old_start_ptr = if old_path.is_relative() {
            old_start_ptr
        } else {
            TreePtr::root()
        };

        let new_start_ptr = if new_path.is_relative() {
            new_start_ptr
        } else {
            TreePtr::root()
        };

        let scheme_name = &self.scheme_name;
        let old_name = old_name.as_ref();
        self.fs
            .tx(async |tx| {
                let mut old_nodes = SmallVec::new();
                let Some((orig_node, _)) = Self::path_nodes(
                    scheme_name,
                    tx,
                    old_start_ptr,
                    &old_path,
                    uid,
                    gid,
                    &mut old_nodes,
                )
                .await?
                .normal()?
                else {
                    return Err(Error::new(ENOENT));
                };

                let Some((orig_parent, _)) = old_nodes.pop() else {
                    return Err(Error::new(EBUSY));
                };

                if !orig_parent.data().permission(uid, gid, Node::MODE_WRITE) {
                    return Err(Error::new(EACCES));
                }

                let mut new_nodes = SmallVec::new();
                let new_node_opt = Self::path_nodes(
                    scheme_name,
                    tx,
                    new_start_ptr,
                    &new_path,
                    uid,
                    gid,
                    &mut new_nodes,
                )
                .await?
                .normal()?;

                let Some((new_parent, _)) = new_nodes.pop() else {
                    return Err(Error::new(EPERM));
                };

                if !new_parent.data().permission(uid, gid, Node::MODE_WRITE) {
                    return Err(Error::new(EACCES));
                }

                if flags & libredox::flag::RENAME_NOREPLACE != 0 {
                    if tx
                        .find_node(new_parent.ptr(), new_name.as_ref())
                        .await
                        .is_ok()
                    {
                        return Err(Error::new(EEXIST));
                    }
                }

                if let Some((ref new_node, _)) = new_node_opt {
                    if new_node.data().is_dir() {
                        if !orig_node.data().is_dir() {
                            return Err(Error::new(EISDIR));
                        }

                        let mut children = Vec::new();
                        tx.child_nodes(new_node.ptr(), &mut children).await?;
                        if !children.is_empty() {
                            return Err(Error::new(ENOTEMPTY));
                        }
                    } else {
                        if orig_node.data().is_dir() {
                            return Err(Error::new(ENOTDIR));
                        }
                    }
                }

                tx.rename_node(
                    orig_parent.ptr(),
                    old_name.as_ref(),
                    new_parent.ptr(),
                    new_name.as_ref(),
                )
                .await?;

                Ok(())
            })
            .await?;

        Ok(0)
    }
}

/// Join two paths and canonicalize it
pub fn resolve_path<'a, 'b, D: Disk>(
    dir: &OpaqueResource,
    path: RedoxReference<'b>,
) -> Result<RedoxReference<'b>> {
    Ok(<OpaqueResource as Resource<D>>::redox_path(dir)
        .join_checked(path)
        .canonical())
}

impl<'sock, D: Disk> SchemeAsync for FileScheme<'sock, D> {
    fn scheme_root(&mut self) -> Result<usize> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.handles.insert(id, Handle::SchemeRoot);
        Ok(id)
    }

    async fn openat(
        &mut self,
        dirfd: usize,
        path: &str,
        flags: usize,
        _fcntl_flags: u32,
        ctx: &CallerCtx,
    ) -> Result<OpenResult> {
        let ref_path = RedoxReference::new(path).ok_or(Error::new(EINVAL))?;
        let handle = self.handles.get(&dirfd).ok_or(Error::new(EBADF))?;
        let path_to_open = handle
            .with_resource(async |file| {
                let path = RedoxReference::new(path).ok_or(Error::new(EINVAL))?;
                Ok::<RedoxReference, Error>(if path.is_relative() {
                    resolve_path::<D>(file, path)?
                } else {
                    path.canonical()
                })
            })
            .await
            .unwrap_or(Ok(ref_path.canonical()))?;

        self.open_internal(TreePtr::root(), path_to_open.to_relative(), flags, ctx)
            .await
    }

    async fn unlinkat(
        &mut self,
        dirfd: usize,
        path: &str,
        flags: usize,
        ctx: &CallerCtx,
    ) -> Result<()> {
        let (_pid, uid, gid) = get_uid_gid_from_pid(&self.proc_creds_capability, ctx.pid)?;
        let ref_path = RedoxReference::new(path).ok_or(Error::new(EINVAL))?;
        let handle = self.handles.get(&dirfd).ok_or(Error::new(EBADF))?;
        let path = handle
            .with_resource(async |file| {
                let path = RedoxReference::new(path).ok_or(Error::new(EINVAL))?;
                Ok::<RedoxReference, Error>(if path.is_relative() {
                    resolve_path::<D>(&file, path)?
                } else {
                    path.canonical()
                })
            })
            .await
            .unwrap_or(Ok(ref_path.canonical()))?;

        let start_ptr = TreePtr::root();

        self.unlink_internal(start_ptr, &path, flags, uid, gid)
            .await
    }

    /* Resource operations */
    async fn read(
        &mut self,
        id: usize,
        buf: &mut [u8],
        offset: u64,
        _fcntl_flags: u32,
        _ctx: &CallerCtx,
    ) -> Result<usize> {
        // println!("Read {}, {:X} {}", id, buf.as_ptr() as usize, buf.len());
        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |e| {
                self.fs
                    .tx(async |tx| e.read(&mut self.fmap, buf, offset, tx))
                    .await
            })
            .await
            .flatten()
    }

    async fn write(
        &mut self,
        id: usize,
        buf: &[u8],
        offset: u64,
        _fcntl_flags: u32,
        _ctx: &CallerCtx,
    ) -> Result<usize> {
        // println!("Write {}, {:X} {}", id, buf.as_ptr() as usize, buf.len());

        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| {
                self.fs
                    .tx(async |tx| file.write(&mut self.fmap, buf, offset, tx))
                    .await
            })
            .await
            .flatten()
    }

    async fn fsize(&mut self, id: usize, _ctx: &CallerCtx) -> Result<u64> {
        // println!("Seek {}, {} {}", id, pos, whence);
        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| self.fs.tx(async |tx| file.fsize(tx)).await)
            .await
            .flatten()
    }

    async fn fchmod(&mut self, id: usize, mode: u16, _ctx: &CallerCtx) -> Result<()> {
        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| self.fs.tx(async |tx| file.fchmod(mode, tx)).await)
            .await
            .flatten()
    }

    async fn fchown(
        &mut self,
        id: usize,
        new_uid: u32,
        new_gid: u32,
        _ctx: &CallerCtx,
    ) -> Result<()> {
        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| {
                self.fs
                    .tx(async |tx| file.fchown(new_uid, new_gid, tx))
                    .await
            })
            .await
            .flatten()
    }

    async fn fcntl(
        &mut self,
        id: usize,
        cmd: usize,
        arg: usize,
        _ctx: &CallerCtx,
    ) -> Result<usize> {
        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| <OpaqueResource as Resource<D>>::fcntl(file, cmd, arg))
            .await
            .flatten()
    }

    async fn fevent(
        &mut self,
        id: usize,
        _flags: EventFlags,
        _ctx: &CallerCtx,
    ) -> Result<EventFlags> {
        self.handles
            .get(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource(async |_| {})
            .await?;
        // EPERM is returned for handles that are always readable or writable
        Err(Error::new(EPERM))
    }

    async fn fpath(&mut self, id: usize, buf: &mut [u8], _ctx: &CallerCtx) -> Result<usize> {
        use std::io::Write;
        // println!("Fpath {}, {:X} {}", id, buf.as_ptr() as usize, buf.len());

        let mut writer = &mut buf[..];

        let handle = self.handles.get(&id);

        match handle
            .ok_or(Error::new(EBADF))?
            .with_resource(async |file| {
                let path = Cow::from(<OpaqueResource as Resource<D>>::path(file));
                let path = path.as_bytes();
                let mut len = writer
                    .write(self.mounted_path.as_bytes())
                    .map_err(|_| Error::new(EIO))?;

                if !path.is_empty() {
                    len += writer.write(b"/").map_err(|_| Error::new(EIO))?;
                    len += writer.write(path).map_err(|_| Error::new(EIO))?;
                }

                Ok(len)
            })
            .await
            .flatten()
        {
            Ok(v) => Ok(v),
            Err(Error { errno: EXDEV }) => {
                let Some(Handle::ResourceExternal((path, _))) = handle else {
                    unreachable!()
                };
                return Ok(writer.write(path.as_bytes()).map_err(|_| Error::new(EIO))?);
            }
            Err(e) => return Err(e),
        }
    }

    async fn flink(&mut self, id: usize, url: &str, ctx: &CallerCtx) -> Result<usize> {
        self.flink_internal(id, TreePtr::root(), url, 0, ctx.uid, ctx.gid)
            .await
    }

    async fn flinkat(
        &mut self,
        id: usize,
        dirid: usize,
        path: &str,
        flags: u32,
        ctx: &CallerCtx,
    ) -> Result<usize> {
        let dir_ptr = match self
            .handles
            .get(&dirid)
            .ok_or(Error::new(EBADF))?
            .with_resource(async |res| <OpaqueResource as Resource<D>>::node_ptr(res))
            .await
        {
            Ok(res) => res,
            Err(_) => TreePtr::root(),
        };

        let (_pid, uid, gid) = get_uid_gid_from_pid(&self.proc_creds_capability, ctx.pid)?;
        self.flink_internal(id, dir_ptr, path, flags, uid, gid)
            .await
    }

    async fn frename(&mut self, id: usize, url: &str, ctx: &CallerCtx) -> Result<usize> {
        let handle = self.handles.get(&id).ok_or(Error::new(EBADF))?;
        let old_path = handle
            .with_resource(async |file| <OpaqueResource as Resource<D>>::path(file).to_string())
            .await?;

        self.frename_internal(
            TreePtr::root(),
            &old_path,
            TreePtr::root(),
            url,
            0,
            ctx.uid,
            ctx.gid,
        )
        .await
    }

    async fn frenameat(
        &mut self,
        old_dir: usize,
        old_path: &str,
        new_dir: usize,
        new_path: &str,
        flags: u32,
        ctx: &CallerCtx,
    ) -> Result<usize> {
        let old_dir_ptr = self
            .handles
            .get(&old_dir)
            .ok_or(Error::new(EBADF))?
            .with_resource(async |res| <OpaqueResource as Resource<D>>::node_ptr(res))
            .await
            .unwrap_or(TreePtr::root());

        let new_dir_ptr = self
            .handles
            .get(&new_dir)
            .ok_or(Error::new(EBADF))?
            .with_resource(async |res| <OpaqueResource as Resource<D>>::node_ptr(res))
            .await
            .unwrap_or(TreePtr::root());

        let (_pid, uid, gid) = get_uid_gid_from_pid(&self.proc_creds_capability, ctx.pid)?;

        self.frename_internal(
            old_dir_ptr,
            old_path,
            new_dir_ptr,
            new_path,
            flags,
            uid,
            gid,
        )
        .await
    }

    async fn fstat(&mut self, id: usize, stat: &mut Stat, _ctx: &CallerCtx) -> Result<()> {
        // println!("Fstat {}, {:X}", id, stat as *mut Stat as usize);
        self.handles
            .get(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource(async |file| self.fs.tx(async |tx| file.stat(stat, tx)).await)
            .await
            .flatten()
    }

    async fn fstatvfs(&mut self, id: usize, stat: &mut StatVfs, _ctx: &CallerCtx) -> Result<()> {
        self.handles
            .get(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource(async |_| {})
            .await?;
        stat.f_bsize = BLOCK_SIZE as u32;
        stat.f_blocks = self.fs.header.size() / (stat.f_bsize as u64);
        stat.f_bfree = self.fs.allocator().free();
        stat.f_bavail = stat.f_bfree;

        Ok(())
    }

    async fn fsync(&mut self, id: usize, _ctx: &CallerCtx) -> Result<()> {
        // println!("Fsync {}", id);
        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| {
                self.fs.tx(async |tx| file.sync(&mut self.fmap, tx)).await
            })
            .await
            .flatten()
    }

    async fn ftruncate(&mut self, id: usize, len: u64, _ctx: &CallerCtx) -> Result<()> {
        // println!("Ftruncate {}, {}", id, len);
        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| self.fs.tx(async |tx| file.truncate(len, tx)).await)
            .await
            .flatten()
    }

    async fn futimens(&mut self, id: usize, times: &[TimeSpec], _ctx: &CallerCtx) -> Result<()> {
        // println!("Futimens {}, {}", id, times.len());
        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| self.fs.tx(async |tx| file.utimens(times, tx)).await)
            .await
            .flatten()
    }

    async fn getdents<'buf>(
        &mut self,
        id: usize,
        buf: DirentBuf<&'buf mut [u8]>,
        opaque_offset: u64,
    ) -> Result<DirentBuf<&'buf mut [u8]>> {
        let mut buf = Some(buf);
        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| {
                self.fs
                    .tx(async |tx| file.getdents(buf.take().unwrap(), opaque_offset, tx))
                    .await
            })
            .await
            .flatten()
    }

    async fn mmap_prep(
        &mut self,
        id: usize,
        offset: u64,
        size: usize,
        flags: MapFlags,
        _ctx: &CallerCtx,
    ) -> Result<usize> {
        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| {
                self.fs
                    .tx(async |tx| file.fmap(&mut self.fmap, flags, size, offset, tx))
                    .await
            })
            .await
            .flatten()
    }
    async fn munmap(
        &mut self,
        id: usize,
        offset: u64,
        size: usize,
        _flags: MunmapFlags,
        _ctx: &CallerCtx,
    ) -> Result<()> {
        self.handles
            .get_mut(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource_mut(async |file| {
                self.fs
                    .tx(async |tx| file.funmap(&mut self.fmap, offset, size, tx))
                    .await
            })
            .await
            .flatten()
    }

    async fn std_fs_call(
        &mut self,
        id: usize,
        kind: StdFsCallKind,
        _payload: &mut [u8],
        metadata: StdFsCallMeta,
        ctx: &CallerCtx,
    ) -> Result<usize> {
        match kind {
            StdFsCallKind::Fchown => {
                let (new_uid, new_gid) = (metadata.arg1 as u32, metadata.arg2 >> 32 as u32);
                let (_pid, uid, gid) = get_uid_gid_from_pid(&self.proc_creds_capability, ctx.pid)?;
                if uid != 0 && (uid != ctx.uid || gid != ctx.gid) {
                    return Err(Error::new(EPERM));
                }
                <Self as SchemeAsync>::fchown(self, id, new_uid, new_gid as u32, ctx)
                    .await
                    .map(|_| 0)
            }
            _ => Err(Error::new(EOPNOTSUPP)),
        }
    }

    async fn inode(&self, id: usize) -> Result<usize> {
        self.handles
            .get(&id)
            .ok_or(Error::new(EBADF))?
            .with_resource(async |file| {
                <OpaqueResource as Resource<D>>::node_ptr(file).id() as usize
            })
            .await
    }
}

impl<'sock, D: Disk> SchemeSync for FileScheme<'sock, D> {
    fn on_close(&mut self, id: usize) {
        // println!("Close {}", id);

        let Some(file) = self.handles.remove(&id) else {
            return;
        };
        let future = file.with_resource(async |file| {
            let node_ptr = <OpaqueResource as Resource<D>>::node_ptr(file);
            let Some(file_info) = self.fmap.get_mut(&node_ptr.id()) else {
                return;
            };

            file_info.open_fds = file_info
                .open_fds
                .checked_sub(1)
                .expect("open_fds not tracked correctly");

            // Check if node no longer in use
            if !file_info.in_use() {
                // Notify filesystem of close
                if let Err(err) = self
                    .fs
                    .tx(async |tx| tx.on_close_node(node_ptr).await)
                    .await
                {
                    log::error!("failed to close node {}: {}", node_ptr.id(), err);
                }

                /*TODO: leaks memory, but why?
                // Remove from fmap list
                self.fmap.remove(&node_ptr.id());
                */
            }
        });
        let _ = block_on(future);
    }

    fn on_sendfd(&mut self, sendfd_request: &SendFdRequest) -> Result<usize> {
        let ctx = sendfd_request.caller();
        let uid = ctx.uid;
        let gid = ctx.gid;

        let future = self
            .handles
            .get(&sendfd_request.id())
            .ok_or(Error::new(EBADF))?
            .with_resource(async |parent_resource| {
                let mut other_scheme_fd = usize::MAX;
                if let Err(e) = sendfd_request.obtain_fd(
                    &self.socket,
                    FobtainFdFlags::empty(),
                    std::slice::from_mut(&mut other_scheme_fd),
                ) {
                    return Err(e);
                }
                let other_scheme_fd = Fd::new(other_scheme_fd);

                let parent_resource_ptr =
                    <OpaqueResource as Resource<D>>::node_ptr(parent_resource);

                let parent_node = self
                    .fs
                    .tx(async |tx| tx.read_tree(parent_resource_ptr).await)
                    .await?;
                if !parent_node.data().is_dir() {
                    return Err(Error::new(ENOTDIR));
                }
                if !parent_node.data().permission(uid, gid, Node::MODE_WRITE) {
                    return Err(Error::new(EACCES));
                }

                let mut url_buf = [0u8; redox_path::PATH_MAX];
                let url_len = other_scheme_fd.fpath(&mut url_buf)?;
                let redox_path =
                    RedoxPath::from_absolute_buf(&url_buf, url_len).ok_or(Error::new(EINVAL))?;
                let (_, path) = redox_path.as_parts().ok_or(Error::new(EINVAL))?;
                let (_, Some(last_part)) = path.dirname_split() else {
                    return Err(Error::new(EINVAL));
                };

                let node_id = {
                    let stat = other_scheme_fd.stat()?;
                    let mode_type = stat.st_mode as u16 & Node::MODE_TYPE;

                    let flags = 0o777;
                    let node_ptr = self
                        .fs
                        .tx(async |tx| {
                            if tx
                                .find_node(parent_resource_ptr, last_part.as_ref())
                                .await
                                .is_ok()
                            {
                                // If the file already exists, we cannot create it again
                                return Err(Error::new(EEXIST));
                            }

                            let ctime = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
                            let mut node = tx
                                .create_node(
                                    parent_resource_ptr,
                                    last_part.as_ref(),
                                    mode_type | (flags as u16 & Node::MODE_PERM),
                                    ctime.as_secs(),
                                    ctime.subsec_nanos(),
                                )
                                .await?;
                            let node_ptr = node.ptr();
                            if node.data().uid() != uid || node.data().gid() != gid {
                                node.data_mut().set_uid(uid);
                                node.data_mut().set_gid(gid);
                                tx.sync_tree(node).await?;
                            }
                            Ok(node_ptr)
                        })
                        .await?;

                    node_ptr.id()
                };

                self.other_scheme_fd_map.insert(node_id, other_scheme_fd);
                Ok(0)
            });
        block_on(future).flatten().map(|e| e as usize)
    }
}

fn get_uid_gid_from_pid(cap_fd: &Fd, target_pid: usize) -> Result<(u32, u32, u32)> {
    let mut buffer = [0u8; mem::size_of::<libredox::protocol::ProcMeta>()];
    let _ = libredox::call::get_proc_credentials(cap_fd.raw(), target_pid, &mut buffer).map_err(
        |e| {
            eprintln!(
                "Failed to get process credentials for pid {}: {:?}",
                target_pid, e
            );
            Error::new(EINVAL)
        },
    )?;
    let mut cursor = 0;
    let pid = read_u32(&buffer, cursor)?;
    cursor += mem::size_of::<u32>() * 3;
    let uid = read_u32(&buffer, cursor)?;
    cursor += mem::size_of::<u32>() * 3;
    let gid = read_u32(&buffer, cursor)?;
    Ok((pid, uid, gid))
}

fn read_u32(buffer: &[u8], offset: usize) -> Result<u32> {
    let bytes = buffer
        .get(offset..offset + 4)
        .and_then(|slice| slice.try_into().ok())
        .ok_or_else(|| Error::new(EINVAL))?;

    Ok(u32::from_le_bytes(bytes))
}
