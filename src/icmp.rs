use std::{io, net::IpAddr, os::raw, pin::Pin};
use std::marker::PhantomPinned;

use futures::stream::Stream;
use futures::task::{Context, Poll, Waker};
use futures::StreamExt;
use log::{error, warn};
use tokio::sync::mpsc::{channel, Receiver, Sender};

use super::lwip::*;
use super::util;
use crate::Error;

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_ICMPV6: u8 = 58;

extern "C" {
    pub fn raw_new(proto: u8_t) -> *mut raw_pcb;
    pub fn raw_new_ip_type(type_: u8_t, proto: u8_t) -> *mut raw_pcb;
    pub fn raw_remove(pcb: *mut raw_pcb);
    pub fn raw_bind(pcb: *mut raw_pcb, ipaddr: *const ip_addr_t) -> err_t;
    pub fn raw_recv(
        pcb: *mut raw_pcb,
        recv: ::std::option::Option<
            unsafe extern "C" fn(
                arg: *mut ::std::os::raw::c_void,
                pcb: *mut raw_pcb,
                p: *mut pbuf,
                addr: *const ip_addr_t,
            ) -> u8_t,
        >,
        recv_arg: *mut ::std::os::raw::c_void,
    );
    pub fn raw_sendto(
        pcb: *mut raw_pcb,
        p: *mut pbuf,
        ipaddr: *const ip_addr_t,
    ) -> err_t;
}

#[repr(C)]
pub struct raw_pcb {
    _unused: [u8; 0],
}

pub unsafe extern "C" fn icmp_recv_cb(
    arg: *mut raw::c_void,
    _pcb: *mut raw_pcb,
    p: *mut pbuf,
    addr: *const ip_addr_t,
) -> u8_t {
    if arg.is_null() {
        warn!("icmp socket has been closed");
        return 0;
    }
    let socket = &mut *(arg as *mut IcmpSocket);
    let src_addr = util::to_socket_addr(&*addr, 0);
    let tot_len = std::ptr::read_unaligned(p).tot_len;
    let mut buf = Vec::with_capacity(tot_len as usize);
    pbuf_copy_partial(p, buf.as_mut_ptr() as *mut _, tot_len, 0);
    buf.set_len(tot_len as usize);
    pbuf_free(p);
    
    if let Err(_) = socket.tx.try_send((buf, src_addr.ip())) {
        // Buffer full
    }
    if let Some(waker) = socket.waker.as_ref() {
        waker.wake_by_ref();
    }
    1
}

fn send_icmp(dst_addr: IpAddr, pcb: usize, data: &[u8]) -> io::Result<()> {
    unsafe {
        let _g = super::LWIP_MUTEX.lock();
        let pbuf =
            pbuf_alloc_reference(data.as_ptr() as *mut _, data.len() as _, pbuf_type_PBUF_REF);
        let dst_ip = util::to_ip_addr_t(dst_addr);
        let err = raw_sendto(pcb as *mut raw_pcb, pbuf, &dst_ip as *const _);
        pbuf_free(pbuf);
        if err != err_enum_t_ERR_OK as err_t {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("raw_sendto error: {}", err),
            ));
        }
        Ok(())
    }
}

type IcmpPkt = (Vec<u8>, IpAddr);

pub struct IcmpSocket {
    pcb_v4: usize,
    pcb_v6: usize,
    waker: Option<Waker>,
    tx: Sender<IcmpPkt>,
    rx: Receiver<IcmpPkt>,
    _pin: PhantomPinned,
}

impl IcmpSocket {
    pub(crate) fn new(buffer_size: usize) -> Result<Pin<Box<Self>>, Error> {
        unsafe {
            let pcb_v4 = raw_new(IPPROTO_ICMP);
            if pcb_v4.is_null() {
                error!("raw_new failed for ICMP");
                return Err(Error::LwIP(-1));
            }
            
            let pcb_v6 = raw_new(IPPROTO_ICMPV6);
            if pcb_v6.is_null() {
                error!("raw_new failed for ICMPv6");
                raw_remove(pcb_v4);
                return Err(Error::LwIP(-1));
            }
            
            let (tx, rx): (Sender<IcmpPkt>, Receiver<IcmpPkt>) = channel(buffer_size);
            let socket = Box::pin(Self {
                pcb_v4: pcb_v4 as usize,
                pcb_v6: pcb_v6 as usize,
                waker: None,
                tx,
                rx,
                _pin: PhantomPinned::default(),
            });
            
            let err = raw_bind(pcb_v4, &ip_addr_any_type);
            if err != err_enum_t_ERR_OK as err_t {
                error!("bind ICMP v4 failed: {}", err);
                raw_remove(pcb_v6);
                return Err(Error::LwIP(err));
            }
            
            let err = raw_bind(pcb_v6, &ip_addr_any_type);
            if err != err_enum_t_ERR_OK as err_t {
                error!("bind ICMP v6 failed: {}", err);
                return Err(Error::LwIP(err));
            }
            
            let arg = &*socket as *const IcmpSocket as *mut raw::c_void;
            raw_recv(pcb_v4, Some(icmp_recv_cb), arg);
            raw_recv(pcb_v6, Some(icmp_recv_cb), arg);
            Ok(socket)
        }
    }

    pub fn split(self: Pin<Box<Self>>) -> (SendHalf, RecvHalf) {
        (SendHalf { pcb_v4: self.pcb_v4, pcb_v6: self.pcb_v6 }, RecvHalf { socket: self })
    }

    pub fn send_to(&self, data: &[u8], dst_addr: IpAddr) -> io::Result<()> {
        let pcb = match dst_addr {
            IpAddr::V4(_) => self.pcb_v4,
            IpAddr::V6(_) => self.pcb_v6,
        };
        send_icmp(dst_addr, pcb, data)
    }

    pub async fn recv_from(&mut self) -> io::Result<IcmpPkt> {
        match self.rx.recv().await {
            Some(pkt) => Ok(pkt),
            None => Err(io::Error::new(
                io::ErrorKind::Other,
                "recv_from icmp socket failed: tx closed",
            )),
        }
    }
}

impl Drop for IcmpSocket {
    fn drop(&mut self) {
        unsafe {
            raw_recv(self.pcb_v4 as *mut raw_pcb, None, std::ptr::null_mut());
            raw_remove(self.pcb_v4 as *mut raw_pcb);
            raw_recv(self.pcb_v6 as *mut raw_pcb, None, std::ptr::null_mut());
            raw_remove(self.pcb_v6 as *mut raw_pcb);
        }
    }
}

impl Stream for IcmpSocket {
    type Item = IcmpPkt;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        let this = unsafe { self.get_unchecked_mut() };

        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(pkt)) => Poll::Ready(Some(pkt)),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                this.waker.replace(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

pub struct SendHalf {
    pub(crate) pcb_v4: usize,
    pub(crate) pcb_v6: usize,
}

impl SendHalf {
    pub fn send_to(&self, data: &[u8], dst_addr: IpAddr) -> io::Result<()> {
        let pcb = match dst_addr {
            IpAddr::V4(_) => self.pcb_v4,
            IpAddr::V6(_) => self.pcb_v6,
        };
        send_icmp(dst_addr, pcb, data)
    }
}

pub struct RecvHalf {
    pub(crate) socket: Pin<Box<IcmpSocket>>,
}

impl RecvHalf {
    pub async fn recv_from(&mut self) -> io::Result<IcmpPkt> {
        match self.socket.next().await {
            Some(pkt) => Ok(pkt),
            None => Err(io::Error::new(
                io::ErrorKind::Other,
                "recv_from icmp socket failed: tx closed",
            )),
        }
    }
}

impl Stream for RecvHalf {
    type Item = IcmpPkt;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.socket).poll_next(cx)
    }
}
